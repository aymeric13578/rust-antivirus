use crate::commands::AnalyzeFileCommand;
use crate::error::AnalysisError;
use crate::use_cases::FileAnalysis;

/// Port : analyse d'un fichier. `AnalyzeFileUseCase` l'implémente ;
/// le scan de dossier ne dépend que de cette interface.
pub trait FileAnalyzer {
    fn analyze(&self, command: AnalyzeFileCommand) -> Result<FileAnalysis, AnalysisError>;
}
