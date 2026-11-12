use antivirus_application::ports::{
    DirectoryWalker, FileContentReader, PlatformFactory, SecureRandom,
};

use super::directory_walker::LinuxDirectoryWalker;
use super::file_reader::LinuxFileReader;
use super::random::LinuxRandom;

/// Adaptateurs Linux.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxPlatform;

impl PlatformFactory for LinuxPlatform {
    fn name(&self) -> &'static str {
        "linux"
    }

    fn file_reader(&self) -> Box<dyn FileContentReader> {
        Box::new(LinuxFileReader)
    }

    fn directory_walker(&self) -> Box<dyn DirectoryWalker> {
        Box::new(LinuxDirectoryWalker)
    }

    fn secure_random(&self) -> Box<dyn SecureRandom> {
        Box::new(LinuxRandom)
    }
}

#[cfg(test)]
mod tests {
    use antivirus_domain::file::{FilePath, FileSize};

    use super::*;

    #[test]
    fn reports_its_name() {
        assert_eq!(LinuxPlatform.name(), "linux");
    }

    #[test]
    fn file_reader_comes_from_the_factory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.bin");
        std::fs::write(&file, b"abc").unwrap();
        let opened = LinuxPlatform
            .file_reader()
            .open(&FilePath::new(&file).unwrap())
            .unwrap();
        assert_eq!(opened.size(), FileSize::new(3));
    }

    #[test]
    fn directory_walker_comes_from_the_factory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.bin"), b"x").unwrap();
        let mut found = 0;
        LinuxPlatform
            .directory_walker()
            .walk(&FilePath::new(dir.path()).unwrap(), &mut |_| found += 1)
            .unwrap();
        assert_eq!(found, 1);
    }

    #[test]
    fn random_comes_from_the_factory() {
        let mut buf = [0u8; 32];
        LinuxPlatform.secure_random().fill(&mut buf).unwrap();
        assert_ne!(buf, [0u8; 32]);
    }
}
