use std::path::PathBuf;

use antivirus_domain::scanning::ScanId;

/// Demande d'analyse d'un fichier. Le chemin est brut : il est validé par le cas d'usage.
#[derive(Debug, Clone)]
pub struct AnalyzeFileCommand {
    pub path: PathBuf,
}

/// Demande de scan d'un dossier. L'identifiant est fourni par l'appelant.
#[derive(Debug, Clone)]
pub struct ScanDirectoryCommand {
    pub scan_id: ScanId,
    pub root: PathBuf,
}
