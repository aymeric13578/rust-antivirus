use std::collections::HashMap;
use std::fmt::Display;
use std::path::Path;
use std::sync::Mutex;

use antivirus_application::error::SignatureRepositoryError;
use antivirus_application::ports::{ContentVerifier, SignatureDomain, SignatureRepository};
use antivirus_domain::detection::ThreatScore;
use antivirus_domain::file::FileHash;
use antivirus_domain::signature::Signature;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use super::database_permissions::create_private_if_missing;
use crate::import::{ImportReport, parse_signature_list};

/// Version du schéma (`PRAGMA user_version`, voir ADR-032). Doit égaler le PRAGMA de SCHEMA.
const SCHEMA_VERSION: i32 = 3;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS signatures (
    algorithm   TEXT    NOT NULL,
    digest      BLOB    NOT NULL,
    threat_name TEXT    NOT NULL CHECK (length(threat_name) > 0),
    score       INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    PRIMARY KEY (algorithm, digest)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS list_meta (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    list    BLOB    NOT NULL,
    sig     BLOB    NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1)
);
PRAGMA user_version = 3;
";

const MISMATCH: &str = "le contenu de la base ne correspond pas à la liste signée";

type Key = (String, Vec<u8>);
type Value = (String, i64);

fn unavailable(e: impl Display) -> SignatureRepositoryError {
    SignatureRepositoryError::Unavailable(e.to_string())
}

fn untrusted(e: impl Display) -> SignatureRepositoryError {
    SignatureRepositoryError::Untrusted(e.to_string())
}

fn user_version(conn: &Connection) -> Result<i32, SignatureRepositoryError> {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(unavailable)
}

/// Contenu attendu de la table d'après la liste (la dernière ligne l'emporte).
fn expected_rows(signatures: &[Signature]) -> HashMap<Key, Value> {
    signatures
        .iter()
        .map(|s| {
            (
                (
                    s.hash().algorithm().name().to_string(),
                    s.hash().as_bytes().to_vec(),
                ),
                (s.threat_name().to_string(), i64::from(s.score().value())),
            )
        })
        .collect()
}

/// La table doit contenir exactement les lignes attendues, ni plus ni moins.
fn verify_table(
    conn: &Connection,
    expected: &HashMap<Key, Value>,
) -> Result<(), SignatureRepositoryError> {
    let mut stmt = conn
        .prepare("SELECT algorithm, digest, threat_name, score FROM signatures")
        .map_err(unavailable)?;
    let mut rows = stmt.query([]).map_err(unavailable)?;
    let mut count = 0usize;
    while let Some(row) = rows.next().map_err(unavailable)? {
        let key: Key = (
            row.get(0).map_err(unavailable)?,
            row.get(1).map_err(unavailable)?,
        );
        let value: Value = (
            row.get(2).map_err(unavailable)?,
            row.get(3).map_err(unavailable)?,
        );
        if expected.get(&key) != Some(&value) {
            return Err(untrusted(MISMATCH));
        }
        count += 1;
    }
    if count != expected.len() {
        return Err(untrusted(MISMATCH));
    }
    Ok(())
}

fn check_importable(conn: &Connection) -> Result<(), SignatureRepositoryError> {
    let version = user_version(conn)?;
    let tables: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
        .map_err(unavailable)?;
    match version {
        0 if tables == 0 => Ok(()),
        0 => Err(unavailable(
            "fichier SQLite existant qui n'est pas une base de signatures",
        )),
        SCHEMA_VERSION => Ok(()),
        1 | 2 => Err(unavailable(format!(
            "base d'un ancien schéma ({version}) : créez une nouvelle base avec import-db"
        ))),
        other => Err(unavailable(format!(
            "version de schéma {other}, attendue {SCHEMA_VERSION}"
        ))),
    }
}

/// Dépôt de signatures SQLite authentifié. Ouvert en lecture seule pour scanner.
pub struct SqliteSignatureRepository {
    conn: Mutex<Connection>,
    signed_by: String,
}

impl SqliteSignatureRepository {
    /// Ouvre une base, vérifie la signature de la liste stockée (domaine et version compris) et
    /// que la table correspond exactement à cette liste. Sinon : `Unavailable` ou `Untrusted`.
    pub fn open(
        path: &Path,
        verifier: &dyn ContentVerifier,
    ) -> Result<Self, SignatureRepositoryError> {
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

        let stored: Option<(Vec<u8>, Vec<u8>, i64)> = conn
            .query_row(
                "SELECT list, sig, version FROM list_meta WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(unavailable)?;
        let Some((list, signature, stored_version)) = stored else {
            return Err(untrusted("signature de la liste absente de la base"));
        };

        let verified = verifier
            .verify(SignatureDomain::SignatureList, &list, &signature)
            .map_err(|e| untrusted(format!("signature invalide : {e}")))?;
        if i64::try_from(verified.version).ok() != Some(stored_version) {
            return Err(untrusted(
                "version enregistrée incohérente avec la signature",
            ));
        }
        let parsed = parse_signature_list(&list[..]).map_err(unavailable)?;
        verify_table(&conn, &expected_rows(&parsed.signatures))?;

        Ok(Self {
            conn: Mutex::new(conn),
            signed_by: verified.key_id,
        })
    }

    /// Identifiant de la clé qui a signé la liste de cette base.
    pub fn signed_by(&self) -> &str {
        &self.signed_by
    }

    /// Remplace le contenu de la base par une liste SIGNÉE. La signature est vérifiée AVANT toute
    /// écriture ; une version strictement inférieure à celle déjà installée est refusée
    /// (retour en arrière, voir ADR-032).
    pub fn import_signed(
        path: &Path,
        list: &[u8],
        signature_file: &[u8],
        verifier: &dyn ContentVerifier,
    ) -> Result<ImportReport, SignatureRepositoryError> {
        let verified = verifier
            .verify(SignatureDomain::SignatureList, list, signature_file)
            .map_err(|e| untrusted(format!("signature refusée : {e}")))?;
        let version =
            i64::try_from(verified.version).map_err(|_| untrusted("version hors limites"))?;
        let parsed = parse_signature_list(list).map_err(unavailable)?;
        if parsed.signatures.is_empty() {
            return Err(unavailable("la liste ne contient aucune signature valide"));
        }

        create_private_if_missing(path)?;
        let mut conn = Connection::open(path).map_err(unavailable)?;
        check_importable(&conn)?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        tx.execute_batch(SCHEMA).map_err(unavailable)?;
        let previous: Option<i64> = tx
            .query_row("SELECT version FROM list_meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(unavailable)?;
        if let Some(old) = previous
            && version < old
        {
            return Err(untrusted(format!(
                "version {version} inférieure à la version installée {old} : retour en arrière refusé"
            )));
        }

        tx.execute("DELETE FROM signatures", [])
            .map_err(unavailable)?;
        {
            let mut insert = tx
                .prepare(
                    "INSERT OR REPLACE INTO signatures (algorithm, digest, threat_name, score) \
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(unavailable)?;
            for s in &parsed.signatures {
                insert
                    .execute(params![
                        s.hash().algorithm().name(),
                        s.hash().as_bytes(),
                        s.threat_name(),
                        s.score().value()
                    ])
                    .map_err(unavailable)?;
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO list_meta (id, list, sig, version) VALUES (1, ?1, ?2, ?3)",
            params![list, signature_file, version],
        )
        .map_err(unavailable)?;
        let stored: i64 = tx
            .query_row("SELECT count(*) FROM signatures", [], |r| r.get(0))
            .map_err(unavailable)?;
        tx.commit().map_err(unavailable)?;

        Ok(ImportReport {
            signatures: usize::try_from(stored).map_err(unavailable)?,
            key_id: verified.key_id,
            rejected_count: parsed.rejected_count,
            rejected: parsed.rejected,
        })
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
    use crate::test_support::{SumVerifier, hash, import_text, line};

    fn open(db: &Path) -> Result<SqliteSignatureRepository, SignatureRepositoryError> {
        SqliteSignatureRepository::open(db, &SumVerifier)
    }

    fn is_unavailable<T>(r: Result<T, SignatureRepositoryError>) -> bool {
        matches!(r.err(), Some(SignatureRepositoryError::Unavailable(_)))
    }

    fn is_untrusted<T>(r: Result<T, SignatureRepositoryError>) -> bool {
        matches!(r.err(), Some(SignatureRepositoryError::Untrusted(_)))
    }

    fn tamper(db: &Path, sql: &str) {
        Connection::open(db).unwrap().execute_batch(sql).unwrap();
    }

    #[test]
    fn finds_an_imported_signature_and_reports_the_signer() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        assert_eq!(import_text(&db, &line(1)).unwrap().signatures, 1);

        let repo = open(&db).unwrap();
        let found = repo.find_by_hash(&hash(1)).unwrap().unwrap();
        assert_eq!(found.threat_name(), "Test.Threat1");
        assert_eq!(repo.signed_by(), "test-key");
    }

    #[test]
    fn unknown_hash_is_none_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        import_text(&db, &line(1)).unwrap();
        assert_eq!(open(&db).unwrap().find_by_hash(&hash(2)), Ok(None));
    }

    #[test]
    fn same_digest_with_another_algorithm_does_not_match() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        import_text(&db, &line(1)).unwrap();
        let other = FileHash::from_hex(HashAlgorithm::Blake3, &format!("{:064x}", 1)).unwrap();
        assert_eq!(open(&db).unwrap().find_by_hash(&other), Ok(None));
    }

    #[test]
    fn importing_again_replaces_the_whole_content() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        import_text(&db, &line(1)).unwrap();
        import_text(&db, &line(2)).unwrap();

        let repo = open(&db).unwrap();
        assert_eq!(repo.find_by_hash(&hash(1)), Ok(None));
        assert!(repo.find_by_hash(&hash(2)).unwrap().is_some());
    }

    #[test]
    fn duplicate_hash_last_line_wins_and_is_counted_once() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        let text = format!(
            "sha256 {0:064x} 50 Old.Name\nsha256 {0:064x} 60 New.Name\n",
            7
        );
        assert_eq!(import_text(&db, &text).unwrap().signatures, 1);

        let found = open(&db).unwrap().find_by_hash(&hash(7)).unwrap().unwrap();
        assert_eq!(
            (found.threat_name(), found.score().value()),
            ("New.Name", 60)
        );
    }

    #[test]
    fn rejected_lines_are_reported_and_valid_ones_kept() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        let report = import_text(&db, &format!("{}garbage\n", line(1))).unwrap();
        assert_eq!((report.signatures, report.rejected_count), (1, 1));
        assert_eq!(report.rejected[0].line, 2);
        assert!(open(&db).is_ok());
    }

    #[test]
    fn missing_empty_and_garbage_databases_are_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        assert!(is_unavailable(open(&dir.path().join("missing.db"))));

        let empty = dir.path().join("empty.db");
        fs::write(&empty, b"").unwrap();
        assert!(is_unavailable(open(&empty)));

        let garbage = dir.path().join("garbage.db");
        fs::write(&garbage, vec![b'x'; 2048]).unwrap();
        assert!(is_unavailable(open(&garbage)));
    }

    #[test]
    fn other_schema_versions_are_refused_on_open() {
        for version in [1, 2, 4] {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("v.db");
            tamper(
                &db,
                &format!("CREATE TABLE signatures (x); PRAGMA user_version = {version};"),
            );
            assert!(is_unavailable(open(&db)), "version {version}");
        }
    }

    #[test]
    fn unsigned_schema_1_database_is_refused_on_import_too() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v1.db");
        tamper(&db, "CREATE TABLE signatures (x); PRAGMA user_version = 1;");
        assert!(is_unavailable(import_text(&db, &line(1))));
    }

    #[test]
    fn import_refuses_a_foreign_sqlite_file() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("foreign.db");
        tamper(&db, "CREATE TABLE other (x);");

        assert!(is_unavailable(import_text(&db, &line(1))));
        let conn = Connection::open(&db).unwrap();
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
    fn bad_signature_is_refused_and_no_database_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        let result =
            SqliteSignatureRepository::import_signed(&db, line(1).as_bytes(), b"0", &SumVerifier);
        assert!(is_untrusted(result));
        assert!(!db.exists());
    }

    #[test]
    fn list_without_any_valid_line_does_not_create_a_database() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        assert!(is_unavailable(import_text(&db, "garbage\n")));
        assert!(!db.exists());
    }

    #[test]
    fn any_tampering_makes_the_database_untrusted() {
        let attacks = [
            "DELETE FROM signatures",
            "INSERT INTO signatures VALUES ('sha256', zeroblob(32), 'Evil', 1)",
            "UPDATE signatures SET score = 1",
            "UPDATE signatures SET threat_name = 'Autre'",
            "UPDATE list_meta SET list = CAST('autre' AS BLOB)",
            "UPDATE list_meta SET sig = CAST('0' AS BLOB)",
            "DELETE FROM list_meta",
        ];
        for sql in attacks {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("sig.db");
            import_text(&db, &format!("{}{}", line(1), line(2))).unwrap();
            tamper(&db, sql);
            assert!(is_untrusted(open(&db)), "attaque : {sql}");
        }
    }

    #[test]
    fn database_itself_refuses_an_invalid_score() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        import_text(&db, &line(1)).unwrap();
        let conn = Connection::open(&db).unwrap();
        assert!(
            conn.execute("UPDATE signatures SET score = 500", [])
                .is_err()
        );
    }

    #[test]
    fn an_older_version_cannot_replace_a_newer_one() {
        use crate::test_support::import_text_v;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        import_text_v(&db, &line(2), 5).unwrap();
        assert!(is_untrusted(import_text_v(&db, &line(1), 4)));
        assert!(open(&db).unwrap().find_by_hash(&hash(2)).unwrap().is_some());
        assert_eq!(open(&db).unwrap().find_by_hash(&hash(1)), Ok(None));
    }

    #[test]
    fn the_same_or_a_newer_version_is_accepted() {
        use crate::test_support::import_text_v;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        import_text_v(&db, &line(1), 5).unwrap();
        import_text_v(&db, &line(2), 5).unwrap();
        import_text_v(&db, &line(3), 6).unwrap();
        assert!(open(&db).unwrap().find_by_hash(&hash(3)).unwrap().is_some());
    }

    #[test]
    fn a_tampered_version_column_makes_the_database_untrusted() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sig.db");
        import_text(&db, &line(1)).unwrap();
        tamper(&db, "UPDATE list_meta SET version = 99");
        assert!(is_untrusted(open(&db)));
    }

    #[test]
    fn a_schema_2_database_is_refused_on_import() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v2.db");
        tamper(&db, "CREATE TABLE signatures (x); PRAGMA user_version = 2;");
        assert!(is_unavailable(import_text(&db, &line(1))));
    }
}
