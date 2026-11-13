use antivirus_application::ports::ParseError;
use antivirus_domain::executable::Endianness;

/// Lecteur d'octets BORNÉ : toute lecture hors du tampon est une erreur, jamais une panique.
/// Les offsets et tailles viennent du fichier (donc d'un attaquant) : additions vérifiées.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ByteReader<'a> {
    data: &'a [u8],
    endianness: Endianness,
}

impl<'a> ByteReader<'a> {
    pub(crate) fn new(data: &'a [u8], endianness: Endianness) -> Self {
        Self { data, endianness }
    }

    pub(crate) fn bytes(&self, offset: u64, len: u64) -> Result<&'a [u8], ParseError> {
        let start = usize::try_from(offset).map_err(|_| ParseError::Truncated)?;
        let end = offset
            .checked_add(len)
            .and_then(|end| usize::try_from(end).ok())
            .ok_or(ParseError::Truncated)?;
        self.data.get(start..end).ok_or(ParseError::Truncated)
    }

    fn array<const N: usize>(&self, offset: u64) -> Result<[u8; N], ParseError> {
        self.bytes(offset, N as u64)?
            .try_into()
            .map_err(|_| ParseError::Truncated)
    }

    pub(crate) fn u16(&self, offset: u64) -> Result<u16, ParseError> {
        let b = self.array::<2>(offset)?;
        Ok(match self.endianness {
            Endianness::Little => u16::from_le_bytes(b),
            Endianness::Big => u16::from_be_bytes(b),
        })
    }

    pub(crate) fn u32(&self, offset: u64) -> Result<u32, ParseError> {
        let b = self.array::<4>(offset)?;
        Ok(match self.endianness {
            Endianness::Little => u32::from_le_bytes(b),
            Endianness::Big => u32::from_be_bytes(b),
        })
    }

    pub(crate) fn u64(&self, offset: u64) -> Result<u64, ParseError> {
        let b = self.array::<8>(offset)?;
        Ok(match self.endianness {
            Endianness::Little => u64::from_le_bytes(b),
            Endianness::Big => u64::from_be_bytes(b),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    #[test]
    fn reads_in_both_byte_orders() {
        let le = ByteReader::new(&DATA, Endianness::Little);
        let be = ByteReader::new(&DATA, Endianness::Big);
        assert_eq!((le.u16(0), be.u16(0)), (Ok(0x0201), Ok(0x0102)));
        assert_eq!((le.u32(4), be.u32(4)), (Ok(0x0807_0605), Ok(0x0506_0708)));
        assert_eq!(le.u64(0), Ok(0x0807_0605_0403_0201));
        assert_eq!(be.u64(0), Ok(0x0102_0304_0506_0708));
    }

    #[test]
    fn reads_past_the_end_are_errors() {
        let r = ByteReader::new(&DATA, Endianness::Little);
        assert_eq!(r.u16(7), Err(ParseError::Truncated));
        assert_eq!(r.u64(1), Err(ParseError::Truncated));
        assert_eq!(r.bytes(0, 9), Err(ParseError::Truncated));
        assert!(r.bytes(8, 0).is_ok());
    }

    #[test]
    fn offset_arithmetic_never_overflows() {
        let r = ByteReader::new(&DATA, Endianness::Little);
        assert_eq!(r.bytes(u64::MAX, 1), Err(ParseError::Truncated));
        assert_eq!(r.bytes(1, u64::MAX), Err(ParseError::Truncated));
        assert_eq!(r.u32(u64::MAX - 1), Err(ParseError::Truncated));
    }
}
