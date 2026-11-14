use antivirus_application::ports::{ExecutableFormatParser, ParseError};
use antivirus_domain::executable::{
    CpuArchitecture, Endianness, ExecutableInfo, ExecutableSection,
};
use antivirus_domain::file::FileType;

use super::byte_reader::ByteReader;

const DOS_MAGIC: &[u8] = b"MZ";
const PE_SIGNATURE: &[u8] = b"PE\0\0";
const E_LFANEW_OFFSET: u64 = 0x3C;
const COFF_HEADER_LEN: u64 = 20;
const SECTION_HEADER_LEN: u64 = 40;
/// Limite réelle du chargeur Windows ; un fichier hostile peut en annoncer 65 535.
const MAX_SECTIONS: u16 = 96;
const PE32_MAGIC: u16 = 0x10B;
const PE32_PLUS_MAGIC: u16 = 0x20B;
const PE32_MIN_OPTIONAL: u16 = 96;
const PE32_PLUS_MIN_OPTIONAL: u16 = 112;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Parseur PE (PE32 et PE32+). Voir ADR-025.
#[derive(Debug, Default, Clone, Copy)]
pub struct PeParser;

fn architecture(machine: u16) -> CpuArchitecture {
    match machine {
        0x14C => CpuArchitecture::X86,
        0x1C4 => CpuArchitecture::Arm,
        0x8664 => CpuArchitecture::X86_64,
        0xAA64 => CpuArchitecture::Aarch64,
        other => CpuArchitecture::Unknown(other),
    }
}

impl ExecutableFormatParser for PeParser {
    fn format(&self) -> FileType {
        FileType::Pe
    }

    fn parse(&self, content: &[u8]) -> Result<ExecutableInfo, ParseError> {
        if !content.starts_with(DOS_MAGIC) {
            return Err(ParseError::NotThisFormat);
        }
        let r = ByteReader::new(content, Endianness::Little);
        // u32 : le décalage ne peut pas déborder les additions en u64 ci-dessous.
        let pe_offset = u64::from(r.u32(E_LFANEW_OFFSET)?);
        if r.bytes(pe_offset, 4)? != PE_SIGNATURE {
            return Err(ParseError::NotThisFormat);
        }

        let coff = pe_offset + 4;
        let machine = r.u16(coff)?;
        let section_count = r.u16(coff + 2)?;
        let optional_size = r.u16(coff + 16)?;
        let optional = coff + COFF_HEADER_LEN;
        if optional_size == 0 {
            return Err(ParseError::Invalid("pas d'en-tête optionnel"));
        }

        let (bits, minimum) = match r.u16(optional)? {
            PE32_MAGIC => (32, PE32_MIN_OPTIONAL),
            PE32_PLUS_MAGIC => (64, PE32_PLUS_MIN_OPTIONAL),
            _ => return Err(ParseError::Invalid("magic de l'en-tête optionnel inconnu")),
        };
        if optional_size < minimum {
            return Err(ParseError::Invalid("en-tête optionnel trop petit"));
        }
        // L'en-tête optionnel entier doit tenir dans le fichier.
        r.bytes(optional, u64::from(optional_size))?;
        let entry_point = u64::from(r.u32(optional + 16)?);

        let sections = read_sections(&r, optional + u64::from(optional_size), section_count)?;
        Ok(ExecutableInfo {
            format: FileType::Pe,
            architecture: architecture(machine),
            endianness: Endianness::Little,
            bits,
            entry_point,
            sections,
        })
    }
}

fn read_sections(
    r: &ByteReader<'_>,
    table_offset: u64,
    count: u16,
) -> Result<Vec<ExecutableSection>, ParseError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_SECTIONS {
        return Err(ParseError::TooLarge("nombre de sections"));
    }
    // La table entière doit tenir dans le fichier : ensuite les lectures ne peuvent plus échouer.
    r.bytes(table_offset, SECTION_HEADER_LEN * u64::from(count))?;
    (0..u64::from(count))
        .map(|index| read_section(r, table_offset + index * SECTION_HEADER_LEN))
        .collect()
}

fn read_section(r: &ByteReader<'_>, base: u64) -> Result<ExecutableSection, ParseError> {
    let name = section_name(r.bytes(base, 8)?);
    let size = u64::from(r.u32(base + 16)?);
    let offset = u64::from(r.u32(base + 20)?);
    let characteristics = r.u32(base + 36)?;
    Ok(ExecutableSection {
        name,
        kind: 0,
        flags: u64::from(characteristics),
        offset,
        size,
        writable: characteristics & SCN_MEM_WRITE != 0,
        executable: characteristics & SCN_MEM_EXECUTE != 0,
    })
}

/// Nom de 8 octets au plus, terminé ou non par un zéro, assaini.
fn section_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end])
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: usize = 64; // décalage de la signature PE dans les fichiers de test
    const COUNT_AT: usize = HEADER + 6;
    const OPTIONAL_SIZE_AT: usize = HEADER + 20;
    const OPTIONAL_AT: usize = HEADER + 24;

    /// Sections : (nom, caractéristiques, offset dans le fichier, taille dans le fichier).
    fn build(is_64: bool, machine: u16, entry: u32, sections: &[(&str, u32, u32, u32)]) -> Vec<u8> {
        let optional_len: usize = if is_64 { 112 } else { 96 };
        let mut b = vec![0u8; HEADER];
        b[..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&(HEADER as u32).to_le_bytes());
        b.extend_from_slice(b"PE\0\0");
        b.extend_from_slice(&machine.to_le_bytes());
        b.extend_from_slice(&u16::try_from(sections.len()).unwrap().to_le_bytes());
        b.extend_from_slice(&[0; 12]);
        b.extend_from_slice(&u16::try_from(optional_len).unwrap().to_le_bytes());
        b.extend_from_slice(&0x0102u16.to_le_bytes());

        let mut optional = vec![0u8; optional_len];
        let magic = if is_64 { PE32_PLUS_MAGIC } else { PE32_MAGIC };
        optional[..2].copy_from_slice(&magic.to_le_bytes());
        optional[16..20].copy_from_slice(&entry.to_le_bytes());
        b.extend_from_slice(&optional);

        for (name, characteristics, raw_offset, raw_size) in sections {
            let mut field = [0u8; 8];
            let bytes = name.as_bytes();
            let len = bytes.len().min(8);
            field[..len].copy_from_slice(&bytes[..len]);
            b.extend_from_slice(&field);
            b.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
            b.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
            b.extend_from_slice(&raw_size.to_le_bytes());
            b.extend_from_slice(&raw_offset.to_le_bytes());
            b.extend_from_slice(&[0; 12]); // relocations, numéros de ligne
            b.extend_from_slice(&characteristics.to_le_bytes());
        }
        b
    }

    fn put(data: &mut [u8], offset: usize, bytes: &[u8]) {
        data[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn standard() -> Vec<u8> {
        build(
            true,
            0x8664,
            0x1000,
            &[
                (".text", 0x6000_0020, 0x400, 0x200),
                (".data", 0xC000_0040, 0x600, 0x100),
            ],
        )
    }

    #[test]
    fn it_reports_the_pe_format() {
        assert_eq!(PeParser.format(), FileType::Pe);
    }

    #[test]
    fn parses_pe32_and_pe32_plus() {
        for is_64 in [false, true] {
            let data = build(
                is_64,
                0x14C,
                0x1234,
                &[(".text", 0x6000_0020, 0x400, 0x200)],
            );
            let info = PeParser.parse(&data).unwrap();
            assert_eq!(info.format, FileType::Pe);
            assert_eq!(info.bits, if is_64 { 64 } else { 32 });
            assert_eq!(info.endianness, Endianness::Little);
            assert_eq!(info.entry_point, 0x1234);
            assert_eq!(info.sections.len(), 1);
            let text = &info.sections[0];
            assert_eq!(text.name, ".text");
            assert_eq!(
                (text.offset, text.size, text.flags),
                (0x400, 0x200, 0x6000_0020)
            );
            assert_eq!((text.writable, text.executable), (false, true));
        }
    }

    #[test]
    fn recognizes_the_cpu_architectures() {
        for (machine, expected) in [
            (0x14C, CpuArchitecture::X86),
            (0x8664, CpuArchitecture::X86_64),
            (0x1C4, CpuArchitecture::Arm),
            (0xAA64, CpuArchitecture::Aarch64),
            (0x1234, CpuArchitecture::Unknown(0x1234)),
        ] {
            let data = build(true, machine, 0, &[]);
            assert_eq!(
                PeParser.parse(&data).unwrap().architecture,
                expected,
                "{machine:#x}"
            );
        }
    }

    #[test]
    fn permissions_are_normalized_from_the_characteristics() {
        let data = build(
            true,
            0x8664,
            0,
            &[
                (".wx", 0xE000_0000, 0, 0),
                (".x", 0x6000_0000, 0, 0),
                (".w", 0xC000_0000, 0, 0),
                (".r", 0x4000_0000, 0, 0),
            ],
        );
        let info = PeParser.parse(&data).unwrap();
        let flags: Vec<(bool, bool)> = info
            .sections
            .iter()
            .map(|s| (s.writable, s.executable))
            .collect();
        assert_eq!(
            flags,
            vec![(true, true), (false, true), (true, false), (false, false)]
        );
    }

    #[test]
    fn other_formats_and_empty_input_are_not_pe() {
        assert_eq!(
            PeParser.parse(b"\x7fELF\x02\x01\x01\x00"),
            Err(ParseError::NotThisFormat)
        );
        assert_eq!(PeParser.parse(b""), Err(ParseError::NotThisFormat));
        assert_eq!(PeParser.parse(b"M"), Err(ParseError::NotThisFormat));
    }

    #[test]
    fn a_dos_magic_alone_is_truncated() {
        assert_eq!(PeParser.parse(b"MZ"), Err(ParseError::Truncated));
    }

    #[test]
    fn an_mz_file_without_pe_signature_is_not_pe() {
        let mut dos = vec![0u8; 128];
        dos[..2].copy_from_slice(b"MZ");
        dos[0x3C..0x40].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(PeParser.parse(&dos), Err(ParseError::NotThisFormat));
        // e_lfanew = 0 : la « signature » serait lue sur l'en-tête DOS lui-même.
        dos[0x3C..0x40].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(PeParser.parse(&dos), Err(ParseError::NotThisFormat));
    }

    #[test]
    fn every_truncation_is_an_error_not_a_panic() {
        for is_64 in [true, false] {
            let full = build(is_64, 0x8664, 1, &[(".text", 0x6000_0020, 0x400, 0x200)]);
            for len in 0..full.len() {
                assert!(PeParser.parse(&full[..len]).is_err(), "longueur {len}");
            }
            assert!(PeParser.parse(&full).is_ok());
        }
    }

    #[test]
    fn a_huge_pe_offset_is_truncated() {
        let mut data = standard();
        put(&mut data, 0x3C, &u32::MAX.to_le_bytes());
        assert_eq!(PeParser.parse(&data), Err(ParseError::Truncated));
    }

    #[test]
    fn an_excessive_section_count_is_refused() {
        for count in [0xFFFFu16, 97] {
            let mut data = standard();
            put(&mut data, COUNT_AT, &count.to_le_bytes());
            assert!(
                matches!(PeParser.parse(&data), Err(ParseError::TooLarge(_))),
                "{count}"
            );
        }
    }

    #[test]
    fn the_maximum_section_count_still_has_to_fit_in_the_file() {
        let mut data = standard();
        put(&mut data, COUNT_AT, &96u16.to_le_bytes());
        assert_eq!(PeParser.parse(&data), Err(ParseError::Truncated));
    }

    #[test]
    fn an_invalid_optional_header_is_refused() {
        let mut none = standard();
        put(&mut none, OPTIONAL_SIZE_AT, &0u16.to_le_bytes());
        let mut small = standard();
        put(&mut small, OPTIONAL_SIZE_AT, &100u16.to_le_bytes()); // PE32+ exige 112
        let mut magic = standard();
        put(&mut magic, OPTIONAL_AT, &0x1234u16.to_le_bytes());
        for data in [none, small, magic] {
            assert!(matches!(PeParser.parse(&data), Err(ParseError::Invalid(_))));
        }
    }

    #[test]
    fn a_huge_optional_header_size_is_truncated() {
        let mut data = standard();
        put(&mut data, OPTIONAL_SIZE_AT, &0xFFFFu16.to_le_bytes());
        assert_eq!(PeParser.parse(&data), Err(ParseError::Truncated));
    }

    #[test]
    fn sections_pointing_outside_the_file_are_described_not_rejected() {
        let data = build(
            true,
            0x8664,
            0,
            &[(".bss", 0xC000_0080, u32::MAX, u32::MAX)],
        );
        let info = PeParser.parse(&data).unwrap();
        assert_eq!(
            (info.sections[0].offset, info.sections[0].size),
            (u64::from(u32::MAX), u64::from(u32::MAX))
        );
    }

    #[test]
    fn names_are_sanitized_and_may_have_no_terminator() {
        let data = build(
            true,
            0x8664,
            0,
            &[
                ("a\u{1b}[31mb", 0, 0, 0),
                ("abcdefgh", 0, 0, 0),
                ("", 0, 0, 0),
            ],
        );
        let info = PeParser.parse(&data).unwrap();
        let names: Vec<&str> = info.sections.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["a?[31mb", "abcdefgh", ""]);
    }

    #[test]
    fn zero_sections_is_valid_and_empty() {
        let mut data = standard();
        put(&mut data, COUNT_AT, &0u16.to_le_bytes());
        assert!(PeParser.parse(&data).unwrap().sections.is_empty());
    }

    #[test]
    fn random_mutations_never_panic() {
        let valid = standard();
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..3000 {
            let mut data = valid.clone();
            for _ in 0..4 {
                let i = (next() % data.len() as u64) as usize;
                data[i] = next() as u8;
            }
            let end = if next() % 4 == 0 {
                (next() % (data.len() as u64 + 1)) as usize
            } else {
                data.len()
            };
            let _ = PeParser.parse(&data[..end]);
        }
    }
}
