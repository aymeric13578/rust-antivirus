mod analyze_file;
mod scan_directory;

pub use analyze_file::{
    AnalyzeFileUseCase, ContentAnalysis, FileAnalysis, MAX_CONTENT_ANALYSIS_SIZE,
};
pub use scan_directory::{
    FileFailure, MAX_REPORTED_FAILURES, ScanCoverage, ScanDirectoryUseCase, ScanReport,
};
