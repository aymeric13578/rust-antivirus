use antivirus_domain::file::{FilePath, FileSize};

use crate::commands::AnalyzeFileCommand;
use crate::error::AnalysisError;
use crate::ports::FileContentReader;

/// Résultat de la première tranche de l'analyse (sera enrichi : format, hachages, verdict).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAnalysis {
    pub path: FilePath,
    pub size: FileSize,
}

pub struct AnalyzeFileUseCase<R: FileContentReader> {
    reader: R,
    max_file_size: FileSize,
}

impl<R: FileContentReader> AnalyzeFileUseCase<R> {
    pub fn new(reader: R, max_file_size: FileSize) -> Self {
        Self {
            reader,
            max_file_size,
        }
    }

    pub fn execute(&self, command: AnalyzeFileCommand) -> Result<FileAnalysis, AnalysisError> {
        let path = FilePath::new(command.path)?;
        let opened = self.reader.open(&path)?;
        let size = opened.size();
        if size > self.max_file_size {
            return Err(AnalysisError::FileTooLarge {
                size,
                limit: self.max_file_size,
            });
        }
        Ok(FileAnalysis { path, size })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::path::PathBuf;

    use antivirus_domain::file::FilePathError;

    use super::*;
    use crate::error::FileAccessError;
    use crate::ports::OpenedFile;

    /// Faux lecteur en mémoire : aucun accès disque.
    struct FakeReader {
        files: HashMap<PathBuf, Result<Vec<u8>, FileAccessError>>,
    }

    impl FakeReader {
        fn with(path: &str, entry: Result<Vec<u8>, FileAccessError>) -> Self {
            Self {
                files: HashMap::from([(PathBuf::from(path), entry)]),
            }
        }
    }

    impl FileContentReader for FakeReader {
        fn open(&self, path: &FilePath) -> Result<OpenedFile, FileAccessError> {
            match self.files.get(path.as_path()) {
                None => Err(FileAccessError::NotFound),
                Some(Err(e)) => Err(e.clone()),
                Some(Ok(bytes)) => Ok(OpenedFile::new(
                    FileSize::new(bytes.len() as u64),
                    Box::new(Cursor::new(bytes.clone())),
                )),
            }
        }
    }

    fn command(path: &str) -> AnalyzeFileCommand {
        AnalyzeFileCommand {
            path: PathBuf::from(path),
        }
    }

    fn use_case(reader: FakeReader, limit: u64) -> AnalyzeFileUseCase<FakeReader> {
        AnalyzeFileUseCase::new(reader, FileSize::new(limit))
    }

    #[test]
    fn returns_path_and_size_for_regular_file() {
        let uc = use_case(FakeReader::with("/a.bin", Ok(vec![0; 10])), 100);
        let result = uc.execute(command("/a.bin")).unwrap();
        assert_eq!(result.size, FileSize::new(10));
        assert_eq!(result.path.as_path(), std::path::Path::new("/a.bin"));
    }

    #[test]
    fn rejects_empty_path() {
        let uc = use_case(FakeReader::with("/a.bin", Ok(vec![])), 100);
        assert_eq!(
            uc.execute(command("")),
            Err(AnalysisError::InvalidPath(FilePathError::Empty))
        );
    }

    #[test]
    fn propagates_not_found() {
        let uc = use_case(FakeReader::with("/a.bin", Ok(vec![])), 100);
        assert_eq!(
            uc.execute(command("/missing")),
            Err(AnalysisError::Access(FileAccessError::NotFound))
        );
    }

    #[test]
    fn propagates_permission_denied() {
        let uc = use_case(
            FakeReader::with("/a.bin", Err(FileAccessError::PermissionDenied)),
            100,
        );
        assert_eq!(
            uc.execute(command("/a.bin")),
            Err(AnalysisError::Access(FileAccessError::PermissionDenied))
        );
    }

    #[test]
    fn rejects_file_above_limit() {
        let uc = use_case(FakeReader::with("/big", Ok(vec![0; 101])), 100);
        assert_eq!(
            uc.execute(command("/big")),
            Err(AnalysisError::FileTooLarge {
                size: FileSize::new(101),
                limit: FileSize::new(100)
            })
        );
    }

    #[test]
    fn accepts_file_exactly_at_limit() {
        let uc = use_case(FakeReader::with("/edge", Ok(vec![0; 100])), 100);
        assert!(uc.execute(command("/edge")).is_ok());
    }
}
