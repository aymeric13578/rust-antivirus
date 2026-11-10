use std::fmt::Display;
use std::path::Path;
use std::sync::Mutex;

use antivirus_application::error::SignatureRepositoryError;
use antivirus_application::ports::SignatureRepository;
use antivirus_domain::detection::ThreatScore;
use antivirus_domain::file::FileHash;
use antivirus_domain::signature::Signature;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use super::database_permissions::create_private_if_missing;

/// Version du schéma, stockée dans `PRAGMA user_version` (voir ADR-012).
const SCHEMA_VERSION: i32 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS signatures (
    algorithm   TEXT    NOT NULL,
    digest      BLOB    NOT NULL,
    threat_name TEXT    NOT NULL CHECK (length(threat_name) > 0),
    score       INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    PRIMARY KEY (algorithm, digest)
) WITHOUT ROWID;
PRAGMA user_version = 1;
";

fn unavailable(e: impl Display) -> SignatureRepositoryError {
    SignatureRepositoryError::Unavailable(e.to_string())
}

fn user_version(conn: &Connection) -> Result<i32, SignatureRepositoryError> {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(unavailable)
}

/// Dépôt de signatures SQLite. Ouvert en lecture seule pour scanner.
pub struct SqliteSignatureRepository {
    conn: Mutex<Connection>,
}

impl SqliteSignatureRepository {
    /// Ouvre une base existante en lecture seule et vérifie qu'elle est exploitable.
    pub fn open(path: &Path) -> Result<Self, SignatureRepositoryError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(unavailable)?;

        let version = user_version(&conn)?;
        if version != SCHEMA_VERSION {
            return Err(unavailable(format!(
                "version de schéma {version}, attendue {SCHEMA_VERSION}"
            )));
        }
        // Prouve que la table existe et que le fichier est lisible.
        conn.query_row("SELECT 1 FROM signatures LIMIT 1", [], |_| Ok(()))
            .optional()
            .map_err(unavailable)?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Crée ou met à jour une base (une seule transaction). Rend le nombre de
    /// signatures écrites. Refuse un fichier SQLite qui n'est pas une base de signatures.
    pub fn import(
        path: &Path,
        signatures: impl IntoIterator<Item = Signature>,
    ) -> Result<usize, SignatureRepositoryError> {
        create_private_if_missing(path)?;
        let mut conn = Connection::open(path).map_err(unavailable)?;

        let version = user_version(&conn)?;
        let tables: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .map_err(unavailable)?;
        match version {
            0 if tables == 0 => {} // base neuve : le schéma est créé ci-dessous
            SCHEMA_VERSION => {}
            0 => {
                return Err(unavailable(
                    "fichier SQLite existant qui n'est pas une base de signatures",
                ));
            }
            other => {
                return Err(unavailable(format!(
                    "version de schéma {other}, attendue {SCHEMA_VERSION}"
                )));
            }
        }

        let tx = conn.transaction().map_err(unavailable)?;
        tx.execute_batch(SCHEMA).map_err(unavailable)?;
        let mut written = 0;
        {
            let mut insert = tx
                .prepare(
                    "INSERT OR REPLACE INTO signatures (algorithm, digest, threat_name, score) \
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(unavailable)?;
            for s in signatures {
                insert
                    .execute(params![
                        s.hash().algorithm().name(),
                        s.hash().as_bytes(),
                        s.threat_name(),
                        s.score().value()
                    ])
                    .map_err(unavailable)?;
                written += 1;
            }
        }
        tx.commit().map_err(unavailable)?;
        Ok(written)
    }
}

impl SignatureRepository for SqliteSignatureRepository {
    fn find_by_hash(&self, hash: &FileHash) -> Result<Option<Signature>, SignatureRepositoryError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| unavailable("verrou de la base empoisonné"))?;
        let row = conn
            .prepare_cached(
                "SELECT threat_name, score FROM signatures WHERE algorithm = ?1 AND digest = ?2",
            )
            .map_err(unavailable)?
            .query_row(params![hash.algorithm().name(), hash.as_bytes()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .optional()
            .map_err(unavailable)?;

        let Some((name, raw_score)) = row else {
            return Ok(None);
        };
        let score = u8::try_from(raw_score)
            .ok()
            .and_then(|v| ThreatScore::new(v).ok())
            .ok_or_else(|| unavailable(format!("score invalide en base : {raw_score}")))?;
        let signature = Signature::new(hash.clone(), name, score).map_err(unavailable)?;
        Ok(Some(signature))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use antivirus_domain::file::HashAlgorithm;

    use super::*;

    fn sig(byte: u8, name: &str) -> Signature {
        Signature::new(
            FileHash::from_digest(HashAlgorithm::Sha256, [byte; 32]),
            name,
            ThreatScore::new(80).unwrap(),
        )
        .unwrap()
    }

    fn is_unavailable<T>(r: Result<T, SignatureRepositoryError>) -> bool {
        matches!(r.err(), Some(SignatureRepositoryError::Unavailable(_)))
    }

    #[test]
    fn finds_an_imported_signature() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        let s = sig(1, "Test.A");
        assert_eq!(SqliteSignatureRepository::import(&db, [s.clone()]), Ok(1));

        let repo = SqliteSignatureRepository::open(&db).unwrap();
        assert_eq!(repo.find_by_hash(s.hash()), Ok(Some(s)));
    }

    #[test]
    fn unknown_hash_is_none_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        SqliteSignatureRepository::import(&db, [sig(1, "Test.A")]).unwrap();

        let repo = SqliteSignatureRepository::open(&db).unwrap();
        let other = FileHash::from_digest(HashAlgorithm::Sha256, [2; 32]);
        assert_eq!(repo.find_by_hash(&other), Ok(None));
    }

    #[test]
    fn same_digest_with_another_algorithm_does_not_match() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        SqliteSignatureRepository::import(&db, [sig(1, "Test.A")]).unwrap();

        let repo = SqliteSignatureRepository::open(&db).unwrap();
        let other = FileHash::from_digest(HashAlgorithm::Blake3, [1; 32]);
        assert_eq!(repo.find_by_hash(&other), Ok(None));
    }

    #[test]
    fn importing_twice_replaces_the_entry() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        SqliteSignatureRepository::import(&db, [sig(1, "Old.Name")]).unwrap();
        SqliteSignatureRepository::import(&db, [sig(1, "New.Name")]).unwrap();

        let repo = SqliteSignatureRepository::open(&db).unwrap();
        let found = repo.find_by_hash(sig(1, "x").hash()).unwrap().unwrap();
        assert_eq!(found.threat_name(), "New.Name");
    }

    #[test]
    fn missing_database_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        assert!(is_unavailable(SqliteSignatureRepository::open(
            &dir.path().join("missing.db")
        )));
    }

    #[test]
    fn empty_file_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("empty.db");
        fs::write(&db, b"").unwrap();
        assert!(is_unavailable(SqliteSignatureRepository::open(&db)));
    }

    #[test]
    fn garbage_file_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("garbage.db");
        fs::write(&db, vec![b'x'; 2048]).unwrap();
        assert!(is_unavailable(SqliteSignatureRepository::open(&db)));
    }

    #[test]
    fn wrong_schema_version_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v2.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE signatures (x); PRAGMA user_version = 2;")
            .unwrap();
        drop(conn);
        assert!(is_unavailable(SqliteSignatureRepository::open(&db)));
    }

    #[test]
    fn import_refuses_a_foreign_sqlite_file() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("foreign.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE other (x);").unwrap();

        assert!(is_unavailable(SqliteSignatureRepository::import(
            &db,
            [sig(1, "Test.A")]
        )));
        let created: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = 'signatures'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(created, 0);
    }

    #[test]
    fn database_itself_refuses_an_invalid_score() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        SqliteSignatureRepository::import(&db, [sig(1, "Test.A")]).unwrap();

        let conn = Connection::open(&db).unwrap();
        assert!(
            conn.execute("UPDATE signatures SET score = 500", [])
                .is_err()
        );
    }
}
