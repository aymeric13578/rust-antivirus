mod file_content_reader;
mod file_type_detector;

pub use file_content_reader::{FileContentReader, OpenedFile};
pub use file_type_detector::{FileTypeDetector, HEADER_LEN};
