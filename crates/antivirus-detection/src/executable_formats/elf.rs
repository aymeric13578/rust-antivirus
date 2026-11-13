use antivirus_application::ports::{ExecutableFormatParser, ParseError};
use antivirus_domain::executable::{
    CpuArchitecture, Endianness, ExecutableInfo, ExecutableSection,
};
use antivirus_domain::file::FileType;

use super::byte_reader::ByteReader;

const MAGIC: &[u8] = b"\x7fELF";
/// Plafond du nombre de sections décrites (un fichier hostile peut en annoncer 65 535).
const MAX_SECTIONS: u16 = 4096;
const MAX_NAME_LEN: usize = 64;
/// Indices de section réservés (dont SHN_XINDEX) : le nom des sections n'est pas lu.
const SHN_LORESERVE: u16 = 0xff00;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;

/// Un drapeau ne compte que pour une section chargée en mémoire.
fn loaded_with(flags: u64, bit: u64) -> bool {
    flags & SHF_ALLOC != 0 && flags & bit != 0
}

/// Parseur ELF (32 et 64 bits, little et big endian). Voir ADR-020.
#[derive(Debug, Default, Clone, Copy)]
pub struct ElfParser;

struct RawSection {
    name_offset: u32,
    kind: u32,
    flags: u64,
    offset: u64,
    size: u64,
}

fn architecture(machine: u16) -> CpuArchitecture {
    match machine {
        3 => CpuArchitecture::X86,
        40 => CpuArchitecture::Arm,
        62 => CpuArchitecture::X86_64,
        183 => CpuArchitecture::Aarch64,
        other => CpuArchitecture::Unknown(other),
    }
}

impl ExecutableFormatParser for ElfParser {
    fn format(&self) -> FileType {
        FileType::Elf
    }

    fn parse(&self, content: &[u8]) -> Result<ExecutableInfo, ParseError> {
        if !content.starts_with(MAGIC) {
            return Err(ParseError::NotThisFormat);
        }
        let Some(&[_, _, _, _, class, data, version, ..]) = content.get(..16) else {
            return Err(ParseError::Truncated);
        };
        let is_64 = match class {
            1 => false,
            2 => true,
            _ => return Err(ParseError::Invalid("classe ELF inconnue")),
        };
        let endianness = match data {
            1 => Endianness::Little,
            2 => Endianness::Big,
            _ => return Err(ParseError::Invalid("ordre des octets inconnu")),
        };
        if version != 1 {
            return Err(ParseError::Invalid("version ELF inconnue"));
        }

        let r = ByteReader::new(content, endianness);
        let machine = r.u16(18)?;
        let (entry, shoff, shentsize, shnum, shstrndx) = if is_64 {
            (r.u64(24)?, r.u64(40)?, r.u16(58)?, r.u16(60)?, r.u16(62)?)
        } else {
            (
                u64::from(r.u32(24)?),
                u64::from(r.u32(32)?),
                r.u16(46)?,
                r.u16(48)?,
                r.u16(50)?,
            )
        };
        let sections = read_sections(&r, is_64, shoff, u64::from(shentsize), shnum, shstrndx)?;

        Ok(ExecutableInfo {
            format: FileType::Elf,
            architecture: architecture(machine),
            endianness,
            bits: if is_64 { 64 } else { 32 },
            entry_point: entry,
            sections,
        })
    }
}

fn read_raw(r: &ByteReader<'_>, is_64: bool, base: u64) -> Result<RawSection, ParseError> {
    // `base` + 40 ne déborde pas : la table entière a déjà été vérifiée.
    let name_offset = r.u32(base)?;
    let kind = r.u32(base + 4)?;
    let (flags, offset, size) = if is_64 {
        (r.u64(base + 8)?, r.u64(base + 24)?, r.u64(base + 32)?)
    } else {
        (
            u64::from(r.u32(base + 8)?),
            u64::from(r.u32(base + 16)?),
            u64::from(r.u32(base + 20)?),
        )
    };
    Ok(RawSection {
        name_offset,
        kind,
        flags,
        offset,
        size,
    })
}

fn read_sections(
    r: &ByteReader<'_>,
    is_64: bool,
    shoff: u64,
    shentsize: u64,
    shnum: u16,
    shstrndx: u16,
) -> Result<Vec<ExecutableSection>, ParseError> {
    if shnum == 0 {
        return Ok(Vec::new());
    }
    if shnum > MAX_SECTIONS {
        return Err(ParseError::TooLarge("nombre de sections"));
    }
    let minimum = if is_64 { 64 } else { 40 };
    if shentsize < minimum {
        return Err(ParseError::Invalid(
            "taille d'entrée de section trop petite",
        ));
    }
    // La table entière doit tenir dans le fichier : après ce contrôle, les adresses
    // `shoff + i * shentsize` ne peuvent plus déborder.
    let table_len = shentsize
        .checked_mul(u64::from(shnum))
        .ok_or(ParseError::Truncated)?;
    r.bytes(shoff, table_len)?;

    let mut raw = Vec::with_capacity(usize::from(shnum));
    for index in 0..u64::from(shnum) {
        raw.push(read_raw(r, is_64, shoff + index * shentsize)?);
    }

    let strtab = if shstrndx < SHN_LORESERVE {
        raw.get(usize::from(shstrndx))
            .and_then(|s| r.bytes(s.offset, s.size).ok())
    } else {
        None
    };

    Ok(raw
        .iter()
        .map(|s| ExecutableSection {
            name: section_name(strtab, s.name_offset),
            kind: s.kind,
            flags: s.flags,
            writable: loaded_with(s.flags, SHF_WRITE),
            executable: loaded_with(s.flags, SHF_EXECINSTR),
            offset: s.offset,
            size: s.size,
        })
        .collect())
}

/// Nom borné et assaini. Hors de la table de noms : chaîne vide.
fn section_name(strtab: Option<&[u8]>, name_offset: u32) -> String {
    let Some(tail) =
        strtab.and_then(|t| usize::try_from(name_offset).ok().and_then(|o| t.get(o..)))
    else {
        return String::new();
    };
    let raw: Vec<u8> = tail
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .take(MAX_NAME_LEN)
        .collect();
    String::from_utf8_lossy(&raw)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Écrivain d'entiers dans l'ordre d'octets voulu.
    struct W {
        buf: Vec<u8>,
        big: bool,
    }

    impl W {
        fn bytes(&mut self, little_endian: &[u8]) {
            if self.big {
                self.buf.extend(little_endian.iter().rev());
            } else {
                self.buf.extend_from_slice(little_endian);
            }
        }
        fn u16(&mut self, v: u16) {
            self.bytes(&v.to_le_bytes());
        }
        fn u32(&mut self, v: u32) {
            self.bytes(&v.to_le_bytes());
        }
        fn u64(&mut self, v: u64) {
            self.bytes(&v.to_le_bytes());
        }
        fn word(&mut self, is_64: bool, v: u64) {
            if is_64 {
                self.u64(v);
            } else {
                self.u32(u32::try_from(v).unwrap());
            }
        }
    }

    fn section(w: &mut W, is_64: bool, name: u32, kind: u32, flags: u64, off: u64, size: u64) {
        w.u32(name);
        w.u32(kind);
        w.word(is_64, flags);
        w.word(is_64, 0);
        w.word(is_64, off);
        w.word(is_64, size);
        w.u32(0);
        w.u32(0);
        w.word(is_64, 0);
        w.word(is_64, 0);
    }

    /// Sections : (nom, type, drapeaux, offset, taille). S'ajoutent la section nulle et `.shstrtab`.
    fn build(
        is_64: bool,
        big: bool,
        machine: u16,
        entry: u64,
        sections: &[(&str, u32, u64, u64, u64)],
    ) -> Vec<u8> {
        let header_len: u64 = if is_64 { 64 } else { 52 };
        let entry_size: u16 = if is_64 { 64 } else { 40 };

        let mut strtab = vec![0u8];
        let mut name_offsets = Vec::new();
        for (name, ..) in sections {
            name_offsets.push(u32::try_from(strtab.len()).unwrap());
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }
        let shstrtab_name = u32::try_from(strtab.len()).unwrap();
        strtab.extend_from_slice(b".shstrtab\0");

        let shoff = header_len + strtab.len() as u64;
        let shnum = u16::try_from(sections.len() + 2).unwrap();

        let mut w = W {
            buf: Vec::new(),
            big,
        };
        w.buf.extend_from_slice(MAGIC);
        w.buf
            .extend_from_slice(&[if is_64 { 2 } else { 1 }, if big { 2 } else { 1 }, 1]);
        w.buf.extend_from_slice(&[0; 9]);
        w.u16(2);
        w.u16(machine);
        w.u32(1);
        w.word(is_64, entry);
        w.word(is_64, 0);
        w.word(is_64, shoff);
        w.u32(0);
        w.u16(u16::try_from(header_len).unwrap());
        w.u16(0);
        w.u16(0);
        w.u16(entry_size);
        w.u16(shnum);
        w.u16(shnum - 1);
        assert_eq!(w.buf.len() as u64, header_len);

        w.buf.extend_from_slice(&strtab);
        section(&mut w, is_64, 0, 0, 0, 0, 0);
        for (i, (_, kind, flags, off, size)) in sections.iter().enumerate() {
            section(&mut w, is_64, name_offsets[i], *kind, *flags, *off, *size);
        }
        section(
            &mut w,
            is_64,
            shstrtab_name,
            3,
            0,
            header_len,
            strtab.len() as u64,
        );
        w.buf
    }

    fn put(data: &mut [u8], offset: usize, bytes: &[u8]) {
        data[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn standard() -> Vec<u8> {
        build(
            true,
            false,
            62,
            0x40_1000,
            &[
                (".text", 1, 6, 0x1000, 0x200),
                (".data", 1, 3, 0x2000, 0x10),
            ],
        )
    }

    fn names(info: &ExecutableInfo) -> Vec<&str> {
        info.sections.iter().map(|s| s.name.as_str()).collect()
    }

    #[test]
    fn it_reports_the_elf_format() {
        assert_eq!(ElfParser.format(), FileType::Elf);
    }

    #[test]
    fn parses_all_four_layouts() {
        for (is_64, big) in [(true, false), (true, true), (false, false), (false, true)] {
            let data = build(is_64, big, 62, 0x1234, &[(".text", 1, 6, 0x100, 0x20)]);
            let info = ElfParser.parse(&data).unwrap();
            assert_eq!(info.format, FileType::Elf);
            assert_eq!(info.bits, if is_64 { 64 } else { 32 });
            assert_eq!(
                info.endianness,
                if big {
                    Endianness::Big
                } else {
                    Endianness::Little
                }
            );
            assert_eq!(info.architecture, CpuArchitecture::X86_64);
            assert_eq!(info.entry_point, 0x1234);
            assert_eq!(names(&info), vec!["", ".text", ".shstrtab"]);
            let text = &info.sections[1];
            assert_eq!(
                (text.kind, text.flags, text.offset, text.size),
                (1, 6, 0x100, 0x20)
            );
        }
    }

    #[test]
    fn recognizes_arm_and_aarch64_and_x86() {
        for (machine, expected) in [
            (183, CpuArchitecture::Aarch64),
            (40, CpuArchitecture::Arm),
            (3, CpuArchitecture::X86),
        ] {
            let data = build(machine != 40 && machine != 3, false, machine, 0, &[]);
            assert_eq!(ElfParser.parse(&data).unwrap().architecture, expected);
        }
    }

    #[test]
    fn unknown_machine_keeps_its_identifier() {
        let data = build(true, false, 8, 0, &[]);
        assert_eq!(
            ElfParser.parse(&data).unwrap().architecture,
            CpuArchitecture::Unknown(8)
        );
    }

    #[test]
    fn other_formats_and_empty_input_are_not_elf() {
        assert_eq!(
            ElfParser.parse(b"MZ\x90\x00"),
            Err(ParseError::NotThisFormat)
        );
        assert_eq!(ElfParser.parse(b""), Err(ParseError::NotThisFormat));
    }

    #[test]
    fn magic_alone_is_truncated() {
        assert_eq!(ElfParser.parse(b"\x7fELF"), Err(ParseError::Truncated));
    }

    #[test]
    fn every_truncation_is_an_error_not_a_panic() {
        for is_64 in [true, false] {
            let full = build(is_64, false, 62, 1, &[(".text", 1, 6, 0x100, 0x20)]);
            for len in 0..full.len() {
                assert!(ElfParser.parse(&full[..len]).is_err(), "longueur {len}");
            }
            assert!(ElfParser.parse(&full).is_ok());
        }
    }

    #[test]
    fn an_excessive_section_count_is_refused() {
        for count in [0xFFFFu16, 4097] {
            let mut data = standard();
            put(&mut data, 60, &count.to_le_bytes());
            assert!(
                matches!(ElfParser.parse(&data), Err(ParseError::TooLarge(_))),
                "{count}"
            );
        }
    }

    #[test]
    fn the_maximum_section_count_still_has_to_fit_in_the_file() {
        let mut data = standard();
        put(&mut data, 60, &4096u16.to_le_bytes());
        assert_eq!(ElfParser.parse(&data), Err(ParseError::Truncated));
    }

    #[test]
    fn a_huge_section_table_offset_does_not_overflow() {
        let mut data = standard();
        put(&mut data, 40, &u64::MAX.to_le_bytes());
        assert_eq!(ElfParser.parse(&data), Err(ParseError::Truncated));
    }

    #[test]
    fn a_too_small_section_entry_size_is_invalid() {
        let mut data = standard();
        put(&mut data, 58, &10u16.to_le_bytes());
        assert!(matches!(
            ElfParser.parse(&data),
            Err(ParseError::Invalid(_))
        ));
    }

    #[test]
    fn a_huge_entry_size_times_count_is_truncated() {
        let mut data = standard();
        put(&mut data, 58, &0xFFFFu16.to_le_bytes());
        put(&mut data, 60, &4000u16.to_le_bytes());
        assert_eq!(ElfParser.parse(&data), Err(ParseError::Truncated));
    }

    #[test]
    fn sections_pointing_outside_the_file_are_described_not_rejected() {
        let data = build(true, false, 62, 0, &[(".bss", 8, 3, 1 << 40, u64::MAX)]);
        let info = ElfParser.parse(&data).unwrap();
        assert_eq!(
            (info.sections[1].offset, info.sections[1].size),
            (1 << 40, u64::MAX)
        );
    }

    #[test]
    fn a_name_offset_outside_the_name_table_gives_an_empty_name() {
        let mut data = standard();
        let shoff = u64::from_le_bytes(data[40..48].try_into().unwrap()) as usize;
        put(&mut data, shoff + 64, &u32::MAX.to_le_bytes());
        let info = ElfParser.parse(&data).unwrap();
        assert_eq!(names(&info), vec!["", "", ".data", ".shstrtab"]);
    }

    #[test]
    fn control_characters_in_names_are_replaced() {
        let data = build(true, false, 62, 0, &[("a\u{1b}[31mb", 1, 0, 0, 0)]);
        let info = ElfParser.parse(&data).unwrap();
        assert_eq!(info.sections[1].name, "a?[31mb");
        assert!(
            info.sections
                .iter()
                .all(|s| !s.name.chars().any(char::is_control))
        );
    }

    #[test]
    fn very_long_names_are_truncated() {
        let long = "a".repeat(200);
        let data = build(true, false, 62, 0, &[(long.as_str(), 1, 0, 0, 0)]);
        assert_eq!(
            ElfParser.parse(&data).unwrap().sections[1]
                .name
                .chars()
                .count(),
            MAX_NAME_LEN
        );
    }

    #[test]
    fn invalid_class_data_and_version_are_refused() {
        for (index, value) in [(4usize, 3u8), (5, 0), (6, 2)] {
            let mut data = standard();
            data[index] = value;
            assert!(
                matches!(ElfParser.parse(&data), Err(ParseError::Invalid(_))),
                "octet {index}"
            );
        }
    }

    #[test]
    fn an_out_of_range_name_table_index_gives_empty_names() {
        let mut data = standard();
        put(&mut data, 62, &0xFFFFu16.to_le_bytes());
        let info = ElfParser.parse(&data).unwrap();
        assert_eq!(info.sections.len(), 4);
        assert!(info.sections.iter().all(|s| s.name.is_empty()));
    }

    #[test]
    fn zero_sections_is_valid_and_empty() {
        let mut data = standard();
        put(&mut data, 60, &0u16.to_le_bytes());
        assert!(ElfParser.parse(&data).unwrap().sections.is_empty());
    }

    #[test]
    fn random_mutations_never_panic() {
        let valid = standard();
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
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
            let _ = ElfParser.parse(&data[..end]);
        }
    }

    #[test]
    fn writable_and_executable_only_count_for_loaded_sections() {
        let data = build(
            true,
            false,
            62,
            0,
            &[
                (".wx", 1, 7, 0, 0),
                (".w", 1, 3, 0, 0),
                (".x", 1, 6, 0, 0),
                (".notloaded", 1, 5, 0, 0),
            ],
        );
        let info = ElfParser.parse(&data).unwrap();
        let flags: Vec<(bool, bool)> = info
            .sections
            .iter()
            .map(|s| (s.writable, s.executable))
            .collect();
        assert_eq!(
            flags,
            vec![
                (false, false),
                (true, true),
                (true, false),
                (false, true),
                (false, false),
                (false, false)
            ]
        );
    }
}
