use antivirus_domain::file::FileHash;
use antivirus_domain::signature::Signature;

use crate::error::SignatureRepositoryError;

/// Port : recherche d'une signature par empreinte.
///
/// - `Ok(Some(_))` : correspondance trouvée ;
/// - `Ok(None)`    : aucune correspondance (cela ne prouve PAS que le fichier est sûr) ;
/// - `Err(_)`      : la recherche n'a pas pu avoir lieu.
pub trait SignatureRepository: Send + Sync {
    fn find_by_hash(&self, hash: &FileHash) -> Result<Option<Signature>, SignatureRepositoryError>;
}
