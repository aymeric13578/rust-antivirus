use antivirus_domain::file::FilePath;

use crate::error::FileAccessError;

/// Élément rencontré pendant le parcours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkItem {
    File(FilePath),
    /// Entrée qu'on n'a pas pu lire (dossier interdit, par exemple).
    Unreadable {
        path: FilePath,
        error: FileAccessError,
    },
}

/// Port : parcours récursif d'un dossier, élément par élément.
///
/// Contrat : seuls les fichiers réguliers sont rendus en `File` ; les liens
/// symboliques ne sont pas suivis (ADR-009) ; une erreur sur un sous-élément
/// devient `Unreadable` et le parcours continue ; `Err` n'est rendu que si la
/// racine elle-même est inutilisable.
pub trait DirectoryWalker: Send + Sync {
    fn walk(&self, root: &FilePath, visit: &mut dyn FnMut(WalkItem))
    -> Result<(), FileAccessError>;
}

/// Permet de choisir l'implémentation à l'exécution (fournie par `PlatformFactory`).
impl DirectoryWalker for Box<dyn DirectoryWalker> {
    fn walk(
        &self,
        root: &FilePath,
        visit: &mut dyn FnMut(WalkItem),
    ) -> Result<(), FileAccessError> {
        (**self).walk(root, visit)
    }
}
