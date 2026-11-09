use std::fs::OpenOptions;
use std::io::{self, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;

use antivirus_application::error::FileAccessError;
use antivirus_application::ports::{FileContentReader, OpenedFile};
use antivirus_domain::file::{FilePath, FileSize};

/// Lecteur de fichiers Linux (voir ADR-009).
///
/// - `O_NOFOLLOW` : refuse un lien symbolique en dernier élément du chemin ;
/// - `O_NONBLOCK` : une ouverture de tube nommé ne bloque pas ;
/// - type et taille lus sur le descripteur ouvert (fstat), jamais sur le chemin.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxFileReader;

impl FileContentReader for LinuxFileReader {
    fn open(&self, path: &FilePath) -> Result<OpenedFile, FileAccessError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path.as_path())
            .map_err(map_open_error)?;

        let metadata = file
            .metadata()
            .map_err(|e| FileAccessError::Io(e.to_string()))?;
        if !metadata.is_file() {
            return Err(FileAccessError::NotARegularFile);
        }
        Ok(OpenedFile::new(
            FileSize::new(metadata.len()),
            Box::new(file),
        ))
    }
}

pub(super) fn map_open_error(e: io::Error) -> FileAccessError {
    if e.raw_os_error() == Some(libc::ELOOP) {
        return FileAccessError::SymbolicLink;
    }
    match e.kind() {
        ErrorKind::NotFound => FileAccessError::NotFound,
        ErrorKind::PermissionDenied => FileAccessError::PermissionDenied,
        _ => FileAccessError::Io(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::unix::fs::symlink;

    use super::*;

    fn path(p: &std::path::Path) -> FilePath {
        FilePath::new(p).unwrap()
    }

    #[test]
    fn opens_a_regular_file_with_its_size_and_content() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.bin");
        std::fs::write(&file, b"hello").unwrap();

        let opened = LinuxFileReader.open(&path(&file)).unwrap();
        assert_eq!(opened.size(), FileSize::new(5));
        let mut text = String::new();
        opened.into_content().read_to_string(&mut text).unwrap();
        assert_eq!(text, "hello");
    }

    #[test]
    fn missing_file_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let result = LinuxFileReader.open(&path(&dir.path().join("missing")));
        assert_eq!(result.err(), Some(FileAccessError::NotFound));
    }

    #[test]
    fn symlink_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.bin");
        let link = dir.path().join("link.bin");
        std::fs::write(&target, b"x").unwrap();
        symlink(&target, &link).unwrap();

        let result = LinuxFileReader.open(&path(&link));
        assert_eq!(result.err(), Some(FileAccessError::SymbolicLink));
    }

    #[test]
    fn directory_is_not_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let result = LinuxFileReader.open(&path(dir.path()));
        assert_eq!(result.err(), Some(FileAccessError::NotARegularFile));
    }

    #[test]
    fn device_file_is_not_a_regular_file() {
        let result = LinuxFileReader.open(&path(std::path::Path::new("/dev/null")));
        assert_eq!(result.err(), Some(FileAccessError::NotARegularFile));
    }
}
