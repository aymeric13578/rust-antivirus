mod analyze_file;
mod scan_directory;

pub use analyze_file::{AnalyzeFileUseCase, FileAnalysis};
pub use scan_directory::{FileFailure, MAX_REPORTED_FAILURES, ScanDirectoryUseCase, ScanReport};
