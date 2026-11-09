use std::path::PathBuf;

/// Demande d'analyse d'un fichier. Le chemin est brut : il est validé par le cas d'usage.
#[derive(Debug, Clone)]
pub struct AnalyzeFileCommand {
    pub path: PathBuf,
}
