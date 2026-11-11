use std::fs::File;
use std::io::{self, Read};

use antivirus_application::ports::SecureRandom;

/// Aléa du noyau Linux (/dev/urandom).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxRandom;

impl SecureRandom for LinuxRandom {
    fn fill(&self, buf: &mut [u8]) -> io::Result<()> {
        File::open("/dev/urandom")?.read_exact(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successive_fills_differ_and_are_not_zero() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        LinuxRandom.fill(&mut a).unwrap();
        LinuxRandom.fill(&mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn empty_buffer_is_fine() {
        assert!(LinuxRandom.fill(&mut []).is_ok());
    }
}
