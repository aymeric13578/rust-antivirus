use std::io::{ErrorKind, Read};

use antivirus_application::error::FileAccessError;
use antivirus_application::ports::{FileHasher, HashedContent};
use antivirus_domain::file::FileDigests;
use sha2::{Digest, Sha256};

const BUFFER_LEN: usize = 64 * 1024;

/// Calcule SHA-256 et BLAKE3 en une seule lecture du flux.
#[derive(Debug, Default, Clone, Copy)]
pub struct StreamingHasher;

impl FileHasher for StreamingHasher {
    fn hash(&self, content: &mut dyn Read) -> Result<HashedContent, FileAccessError> {
        let mut sha256 = Sha256::new();
        let mut blake3 = blake3::Hasher::new();
        let mut buffer = vec![0u8; BUFFER_LEN];
        let mut bytes_read: u64 = 0;

        loop {
            let n = match content.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(FileAccessError::Io(e.to_string())),
            };
            sha256.update(&buffer[..n]);
            blake3.update(&buffer[..n]);
            bytes_read += n as u64;
        }

        let sha256: [u8; 32] = sha256.finalize().into();
        let blake3: [u8; 32] = *blake3.finalize().as_bytes();
        Ok(HashedContent {
            digests: FileDigests::from_raw(sha256, blake3),
            bytes_read,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn hash(data: &[u8]) -> HashedContent {
        StreamingHasher
            .hash(&mut Cursor::new(data.to_vec()))
            .unwrap()
    }

    #[test]
    fn known_vectors_for_empty_input() {
        let h = hash(b"");
        assert_eq!(
            h.digests.sha256.to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            h.digests.blake3.to_hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(h.bytes_read, 0);
    }

    #[test]
    fn known_vector_sha256_abc() {
        assert_eq!(
            hash(b"abc").digests.sha256.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn multi_buffer_input_matches_one_shot_hashes() {
        let data = vec![b'a'; BUFFER_LEN * 2 + 123];
        let h = hash(&data);
        let expected_sha: [u8; 32] = Sha256::digest(&data).into();
        let expected_b3 = *blake3::hash(&data).as_bytes();
        assert_eq!(h.digests, FileDigests::from_raw(expected_sha, expected_b3));
        assert_eq!(h.bytes_read, data.len() as u64);
    }
}
