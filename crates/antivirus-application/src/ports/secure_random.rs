/// Port : octets aléatoires cryptographiquement sûrs (fournis par la plateforme).
pub trait SecureRandom: Send + Sync {
    fn fill(&self, buf: &mut [u8]) -> std::io::Result<()>;
}
