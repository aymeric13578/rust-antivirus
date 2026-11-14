use antivirus_application::ports::{ExecutableFormatParser, ParseError};
use antivirus_domain::executable::{
    CpuArchitecture, Endianness, ExecutableInfo, ExecutableSection,
};
use antivirus_domain::file::FileType;

use super::byte_reader::ByteReader;

/// Nombre maximal de tranches d'un binaire universel. Partagé avec `MagicBytesDetector`,
/// qui s'en sert pour distinguer un fat Mach-O d'une classe Java (même signature CAFEBABE).
pub(crate) const MAX_FAT_ARCHES: u32 = 30;
const MAX_LOAD_COMMANDS: u32 = 1024;
const MAX_SECTIONS: usize = 4096;
const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;
const LC_MAIN: u32 = 0x8000_0028;
const VM_PROT_WRITE: u32 = 2;
const VM_PROT_EXECUTE: u32 = 4;

/// Parseur Mach-O, fin et universel (fat). Voir ADR-028.
#[derive(Debug, Default, Clone, Copy)]
pub struct MachOParser;

fn architecture(cputype: u32) -> CpuArchitecture {
    match cputype {
        7 => CpuArchitecture::X86,
        0x0100_0007 => CpuArchitecture::X86_64,
        12 => CpuArchitecture::Arm,
        0x0100_000C => CpuArchitecture::Aarch64,
        other => CpuArchitecture::Unknown(u16::try_from(other).unwrap_or(u16::MAX)),
    }
}

impl ExecutableFormatParser for MachOParser {
    fn format(&self) -> FileType {
        FileType::MachO
    }

    fn parse(&self, content: &[u8]) -> Result<ExecutableInfo, ParseError> {
        match content.get(..4) {
            Some([0xCA, 0xFE, 0xBA, 0xBE]) => parse_fat(content, false),
            Some([0xCA, 0xFE, 0xBA, 0xBF]) => parse_fat(content, true),
            _ => parse_thin(content, MAX_SECTIONS),
        }
    }
}

fn parse_fat(content: &[u8], is_64: bool) -> Result<ExecutableInfo, ParseError> {
    // L'en-tête d'un binaire universel est toujours en big endian.
    let r = ByteReader::new(content, Endianness::Big);
    let count = r.u32(4)?;
    if count == 0 {
        return Err(ParseError::Invalid("binaire universel sans architecture"));
    }
    if count > MAX_FAT_ARCHES {
        return Err(ParseError::TooLarge("architectures du binaire universel"));
    }
    let entry_len: u64 = if is_64 { 32 } else { 20 };
    r.bytes(8, entry_len * u64::from(count))?;

    let mut first: Option<ExecutableInfo> = None;
    let mut sections = Vec::new();
    for index in 0..u64::from(count) {
        let base = 8 + index * entry_len;
        let (offset, size) = if is_64 {
            (r.u64(base + 8)?, r.u64(base + 16)?)
        } else {
            (u64::from(r.u32(base + 8)?), u64::from(r.u32(base + 12)?))
        };
        let slice = r.bytes(offset, size)?;
        // Une tranche qui est elle-même un binaire universel donne `NotThisFormat` ici : refusée.
        let mut info = parse_thin(slice, MAX_SECTIONS - sections.len()).map_err(|e| match e {
            ParseError::NotThisFormat => ParseError::Invalid("tranche qui n'est pas un Mach-O"),
            other => other,
        })?;
        // Les offsets d'une tranche sont relatifs à la tranche : on les rend relatifs au fichier.
        for section in &mut info.sections {
            section.offset = section.offset.saturating_add(offset);
        }
        sections.append(&mut info.sections);
        if first.is_none() {
            first = Some(info);
        }
    }
    let mut info = first.ok_or(ParseError::Invalid("binaire universel sans tranche"))?;
    info.sections = sections;
    Ok(info)
}

fn parse_thin(data: &[u8], max_sections: usize) -> Result<ExecutableInfo, ParseError> {
    let (bits, endianness) = match data.get(..4) {
        Some([0xCE, 0xFA, 0xED, 0xFE]) => (32u8, Endianness::Little),
        Some([0xCF, 0xFA, 0xED, 0xFE]) => (64, Endianness::Little),
        Some([0xFE, 0xED, 0xFA, 0xCE]) => (32, Endianness::Big),
        Some([0xFE, 0xED, 0xFA, 0xCF]) => (64, Endianness::Big),
        _ => return Err(ParseError::NotThisFormat),
    };
    let is_64 = bits == 64;
    let r = ByteReader::new(data, endianness);
    let header_len: u64 = if is_64 { 32 } else { 28 };
    r.bytes(0, header_len)?;
    let cputype = r.u32(4)?;
    let command_count = r.u32(16)?;
    let commands_len = u64::from(r.u32(20)?);
    if command_count > MAX_LOAD_COMMANDS {
        return Err(ParseError::TooLarge("nombre de commandes de chargement"));
    }
    // Toute la zone des commandes tient dans le fichier : `end` ne déborde pas.
    r.bytes(header_len, commands_len)?;
    let end = header_len + commands_len;

    let mut offset = header_len;
    let mut sections = Vec::new();
    let mut entry_point = 0;
    for _ in 0..command_count {
        if end - offset < 8 {
            return Err(ParseError::Invalid(
                "commande de chargement hors de la zone",
            ));
        }
        let cmd = r.u32(offset)?;
        let cmdsize = u64::from(r.u32(offset + 4)?);
        if cmdsize < 8 || cmdsize > end - offset {
            return Err(ParseError::Invalid("taille de commande invalide"));
        }
        match cmd {
            LC_SEGMENT if !is_64 => {
                read_segment(&r, false, offset, cmdsize, &mut sections, max_sections)?;
            }
            LC_SEGMENT_64 if is_64 => {
                read_segment(&r, true, offset, cmdsize, &mut sections, max_sections)?;
            }
            LC_MAIN => {
                if cmdsize < 24 {
                    return Err(ParseError::Invalid("commande LC_MAIN trop petite"));
                }
                entry_point = r.u64(offset + 8)?;
            }
            _ => {}
        }
        offset += cmdsize;
    }

    Ok(ExecutableInfo {
        format: FileType::MachO,
        architecture: architecture(cputype),
        endianness,
        bits,
        entry_point,
        sections,
    })
}

fn read_segment(
    r: &ByteReader<'_>,
    is_64: bool,
    offset: u64,
    cmdsize: u64,
    sections: &mut Vec<ExecutableSection>,
    max_sections: usize,
) -> Result<(), ParseError> {
    let (segment_len, section_len): (u64, u64) = if is_64 { (72, 80) } else { (56, 68) };
    if cmdsize < segment_len {
        return Err(ParseError::Invalid("commande de segment trop petite"));
    }
    let (initprot, count) = if is_64 {
        (r.u32(offset + 60)?, r.u32(offset + 64)?)
    } else {
        (r.u32(offset + 44)?, r.u32(offset + 48)?)
    };
    let count = u64::from(count);
    if count * section_len > cmdsize - segment_len {
        return Err(ParseError::Invalid("sections hors du segment"));
    }
    if sections.len() as u64 + count > max_sections as u64 {
        return Err(ParseError::TooLarge("nombre de sections"));
    }
    for index in 0..count {
        sections.push(read_section(
            r,
            is_64,
            offset + segment_len + index * section_len,
            initprot,
        )?);
    }
    Ok(())
}

fn read_section(
    r: &ByteReader<'_>,
    is_64: bool,
    base: u64,
    initprot: u32,
) -> Result<ExecutableSection, ParseError> {
    let name = format!(
        "{},{}",
        c_string(r.bytes(base + 16, 16)?),
        c_string(r.bytes(base, 16)?)
    );
    let (size, file_offset, flags) = if is_64 {
        (r.u64(base + 40)?, r.u32(base + 48)?, r.u32(base + 64)?)
    } else {
        (
            u64::from(r.u32(base + 36)?),
            r.u32(base + 40)?,
            r.u32(base + 56)?,
        )
    };
    Ok(ExecutableSection {
        name,
        kind: flags & 0xFF,
        flags: u64::from(flags),
        offset: u64::from(file_offset),
        size,
        writable: initprot & VM_PROT_WRITE != 0,
        executable: initprot & VM_PROT_EXECUTE != 0,
    })
}

/// Champ de 16 octets, terminé ou non par un zéro, assaini.
fn c_string(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end])
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const X86_64: u32 = 0x0100_0007;
    const ARM64: u32 = 0x0100_000C;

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

    /// Section : (nom, drapeaux, offset dans le fichier, taille).
    type Sect = (&'static str, u32, u64, u64);
    /// Segment : (nom, initprot, sections).
    type Seg = (&'static str, u32, Vec<Sect>);

    fn pad16(name: &str) -> [u8; 16] {
        let mut field = [0u8; 16];
        let bytes = name.as_bytes();
        let len = bytes.len().min(16);
        field[..len].copy_from_slice(&bytes[..len]);
        field
    }

    fn build(
        is_64: bool,
        big: bool,
        cputype: u32,
        entry: Option<u64>,
        segments: &[Seg],
    ) -> Vec<u8> {
        let (segment_len, section_len) = if is_64 { (72u32, 80u32) } else { (56, 68) };
        let mut c = W {
            buf: Vec::new(),
            big,
        };
        let mut command_count = 0u32;
        for (segname, initprot, sects) in segments {
            command_count += 1;
            let nsects = u32::try_from(sects.len()).unwrap();
            c.u32(if is_64 { LC_SEGMENT_64 } else { LC_SEGMENT });
            c.u32(segment_len + section_len * nsects);
            c.buf.extend_from_slice(&pad16(segname));
            for _ in 0..4 {
                c.word(is_64, 0); // vmaddr, vmsize, fileoff, filesize
            }
            c.u32(7); // maxprot
            c.u32(*initprot);
            c.u32(nsects);
            c.u32(0); // flags
            for (name, flags, offset, size) in sects {
                c.buf.extend_from_slice(&pad16(name));
                c.buf.extend_from_slice(&pad16(segname));
                c.word(is_64, 0); // addr
                c.word(is_64, *size);
                c.u32(u32::try_from(*offset).unwrap());
                c.u32(0); // align
                c.u32(0); // reloff
                c.u32(0); // nreloc
                c.u32(*flags);
                c.u32(0); // reserved1
                c.u32(0); // reserved2
                if is_64 {
                    c.u32(0); // reserved3
                }
            }
        }
        if let Some(e) = entry {
            command_count += 1;
            c.u32(LC_MAIN);
            c.u32(24);
            c.u64(e);
            c.u64(0);
        }

        let magic: [u8; 4] = match (is_64, big) {
            (false, false) => [0xCE, 0xFA, 0xED, 0xFE],
            (true, false) => [0xCF, 0xFA, 0xED, 0xFE],
            (false, true) => [0xFE, 0xED, 0xFA, 0xCE],
            (true, true) => [0xFE, 0xED, 0xFA, 0xCF],
        };
        let mut w = W {
            buf: magic.to_vec(),
            big,
        };
        w.u32(cputype);
        w.u32(0); // cpusubtype
        w.u32(2); // filetype
        w.u32(command_count);
        w.u32(u32::try_from(c.buf.len()).unwrap());
        w.u32(0); // flags
        if is_64 {
            w.u32(0); // reserved
        }
        w.buf.extend_from_slice(&c.buf);
        w.buf
    }

    fn fat(is_64: bool, slices: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let entry_len = if is_64 { 32 } else { 20 };
        let mut offset = 8 + entry_len * slices.len();
        let mut b = Vec::new();
        b.extend_from_slice(if is_64 {
            &[0xCA, 0xFE, 0xBA, 0xBF]
        } else {
            &[0xCA, 0xFE, 0xBA, 0xBE]
        });
        b.extend_from_slice(&u32::try_from(slices.len()).unwrap().to_be_bytes());
        for (cputype, data) in slices {
            b.extend_from_slice(&cputype.to_be_bytes());
            b.extend_from_slice(&0u32.to_be_bytes());
            if is_64 {
                b.extend_from_slice(&(offset as u64).to_be_bytes());
                b.extend_from_slice(&(data.len() as u64).to_be_bytes());
            } else {
                b.extend_from_slice(&u32::try_from(offset).unwrap().to_be_bytes());
                b.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
            }
            b.extend_from_slice(&0u32.to_be_bytes()); // align
            if is_64 {
                b.extend_from_slice(&0u32.to_be_bytes()); // reserved
            }
            offset += data.len();
        }
        for (_, data) in slices {
            b.extend_from_slice(data);
        }
        b
    }

    fn put(data: &mut [u8], offset: usize, bytes: &[u8]) {
        data[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    /// Mach-O 64 bits little endian x86_64 : positions fixes (ncmds 16, sizeofcmds 20,
    /// cmdsize du premier segment 36, nsects du premier segment 96).
    fn standard() -> Vec<u8> {
        build(
            true,
            false,
            X86_64,
            Some(0x1000),
            &[
                (
                    "__TEXT",
                    5,
                    vec![
                        ("__text", 0x8000_0400, 0x1000, 0x200),
                        ("__stubs", 0x8000_0408, 0x1200, 0x10),
                    ],
                ),
                ("__DATA", 3, vec![("__data", 0, 0x2000, 0x10)]),
            ],
        )
    }

    fn names(info: &ExecutableInfo) -> Vec<&str> {
        info.sections.iter().map(|s| s.name.as_str()).collect()
    }

    fn many(count: usize) -> Vec<Sect> {
        (0..count).map(|_| ("__s", 0u32, 0u64, 0u64)).collect()
    }

    #[test]
    fn it_reports_the_mach_o_format() {
        assert_eq!(MachOParser.format(), FileType::MachO);
    }

    #[test]
    fn parses_all_four_thin_layouts() {
        for (is_64, big) in [(true, false), (true, true), (false, false), (false, true)] {
            let data = build(
                is_64,
                big,
                X86_64,
                Some(0x1234),
                &[("__TEXT", 5, vec![("__text", 0x8000_0402, 0x100, 0x20)])],
            );
            let info = MachOParser.parse(&data).unwrap();
            assert_eq!(info.format, FileType::MachO);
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
            assert_eq!(info.sections.len(), 1);
            let s = &info.sections[0];
            assert_eq!(s.name, "__TEXT,__text");
            assert_eq!(
                (s.kind, s.flags, s.offset, s.size),
                (2, 0x8000_0402, 0x100, 0x20)
            );
            assert_eq!((s.writable, s.executable), (false, true));
        }
    }

    #[test]
    fn recognizes_the_cpu_architectures() {
        for (cputype, expected) in [
            (7, CpuArchitecture::X86),
            (X86_64, CpuArchitecture::X86_64),
            (12, CpuArchitecture::Arm),
            (ARM64, CpuArchitecture::Aarch64),
            (18, CpuArchitecture::Unknown(18)),
            (0x0200_000C, CpuArchitecture::Unknown(u16::MAX)),
        ] {
            let data = build(true, false, cputype, None, &[]);
            assert_eq!(
                MachOParser.parse(&data).unwrap().architecture,
                expected,
                "{cputype:#x}"
            );
        }
    }

    #[test]
    fn permissions_are_normalized_from_the_segment_protection() {
        let data = build(
            true,
            false,
            X86_64,
            None,
            &[
                ("__A", 7, vec![("__a", 0, 0, 0)]),
                ("__B", 5, vec![("__b", 0, 0, 0)]),
                ("__C", 3, vec![("__c", 0, 0, 0)]),
                ("__D", 1, vec![("__d", 0, 0, 0)]),
            ],
        );
        let info = MachOParser.parse(&data).unwrap();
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
    fn other_formats_and_empty_input_are_not_mach_o() {
        assert_eq!(
            MachOParser.parse(b"\x7fELF\x02\x01\x01\x00"),
            Err(ParseError::NotThisFormat)
        );
        assert_eq!(
            MachOParser.parse(b"MZ\x90\x00"),
            Err(ParseError::NotThisFormat)
        );
        assert_eq!(MachOParser.parse(b""), Err(ParseError::NotThisFormat));
        assert_eq!(
            MachOParser.parse(b"\xCF\xFA"),
            Err(ParseError::NotThisFormat)
        );
    }

    #[test]
    fn a_magic_alone_is_truncated() {
        assert_eq!(
            MachOParser.parse(b"\xCF\xFA\xED\xFE"),
            Err(ParseError::Truncated)
        );
        assert_eq!(
            MachOParser.parse(b"\xCA\xFE\xBA\xBE"),
            Err(ParseError::Truncated)
        );
    }

    #[test]
    fn every_truncation_is_an_error_not_a_panic() {
        let thin = standard();
        let universal = fat(
            false,
            &[
                (X86_64, standard()),
                (
                    ARM64,
                    build(
                        false,
                        true,
                        ARM64,
                        Some(1),
                        &[("__TEXT", 5, vec![("__t", 0, 1, 1)])],
                    ),
                ),
            ],
        );
        for full in [thin, universal] {
            for len in 0..full.len() {
                assert!(MachOParser.parse(&full[..len]).is_err(), "longueur {len}");
            }
            assert!(MachOParser.parse(&full).is_ok());
        }
    }

    #[test]
    fn an_excessive_command_count_is_refused() {
        for count in [u32::MAX, 1025] {
            let mut data = standard();
            put(&mut data, 16, &count.to_le_bytes());
            assert!(
                matches!(MachOParser.parse(&data), Err(ParseError::TooLarge(_))),
                "{count}"
            );
        }
    }

    #[test]
    fn a_huge_commands_size_is_truncated() {
        let mut data = standard();
        put(&mut data, 20, &u32::MAX.to_le_bytes());
        assert_eq!(MachOParser.parse(&data), Err(ParseError::Truncated));
    }

    #[test]
    fn invalid_command_sizes_are_refused() {
        for size in [0u32, 4, 0xFFFF] {
            let mut data = standard();
            put(&mut data, 36, &size.to_le_bytes());
            assert!(
                matches!(MachOParser.parse(&data), Err(ParseError::Invalid(_))),
                "{size}"
            );
        }
    }

    #[test]
    fn a_section_count_larger_than_its_segment_is_invalid() {
        let mut data = standard();
        put(&mut data, 96, &1000u32.to_le_bytes());
        assert!(matches!(
            MachOParser.parse(&data),
            Err(ParseError::Invalid(_))
        ));
    }

    #[test]
    fn the_total_section_count_is_bounded() {
        let at_limit = build(true, false, X86_64, None, &[("__TEXT", 5, many(4096))]);
        assert_eq!(MachOParser.parse(&at_limit).unwrap().sections.len(), 4096);
        let over = build(true, false, X86_64, None, &[("__TEXT", 5, many(4097))]);
        assert!(matches!(
            MachOParser.parse(&over),
            Err(ParseError::TooLarge(_))
        ));
    }

    #[test]
    fn sections_pointing_outside_the_file_are_described_not_rejected() {
        let data = build(
            true,
            false,
            X86_64,
            None,
            &[(
                "__DATA",
                3,
                vec![("__bss", 1, u64::from(u32::MAX), u64::MAX)],
            )],
        );
        let info = MachOParser.parse(&data).unwrap();
        assert_eq!(
            (info.sections[0].offset, info.sections[0].size),
            (u64::from(u32::MAX), u64::MAX)
        );
    }

    #[test]
    fn names_are_sanitized_and_may_have_no_terminator() {
        let data = build(
            true,
            false,
            X86_64,
            None,
            &[(
                "a\u{1b}b",
                5,
                vec![("abcdefghijklmnop", 0, 0, 0), ("", 0, 0, 0)],
            )],
        );
        let info = MachOParser.parse(&data).unwrap();
        assert_eq!(names(&info), vec!["a?b,abcdefghijklmnop", "a?b,"]);
    }

    #[test]
    fn the_entry_point_comes_from_lc_main_only() {
        assert_eq!(
            MachOParser
                .parse(&build(true, false, X86_64, Some(0xABC), &[]))
                .unwrap()
                .entry_point,
            0xABC
        );
        assert_eq!(
            MachOParser
                .parse(&build(true, false, X86_64, None, &[]))
                .unwrap()
                .entry_point,
            0
        );

        let mut small = build(true, false, X86_64, Some(1), &[]);
        put(&mut small, 36, &16u32.to_le_bytes());
        assert!(matches!(
            MachOParser.parse(&small),
            Err(ParseError::Invalid(_))
        ));
    }

    #[test]
    fn zero_commands_is_valid_and_empty() {
        let info = MachOParser
            .parse(&build(true, false, X86_64, None, &[]))
            .unwrap();
        assert!(info.sections.is_empty());
    }

    #[test]
    fn a_universal_binary_merges_all_slices_and_keeps_the_first_architecture() {
        for is_64 in [false, true] {
            let first = build(
                true,
                false,
                X86_64,
                Some(0x10),
                &[("__TEXT", 5, vec![("__text", 0, 1, 1)])],
            );
            let second = build(
                true,
                false,
                ARM64,
                Some(0x20),
                &[("__TEXT", 7, vec![("__text", 0, 2, 2), ("__wx", 0, 3, 3)])],
            );
            let info = MachOParser
                .parse(&fat(is_64, &[(X86_64, first), (ARM64, second)]))
                .unwrap();
            assert_eq!(info.architecture, CpuArchitecture::X86_64);
            assert_eq!(info.entry_point, 0x10);
            assert_eq!(
                names(&info),
                vec!["__TEXT,__text", "__TEXT,__text", "__TEXT,__wx"]
            );
            // La section W+X de la SECONDE tranche reste visible des heuristiques.
            assert!(info.sections.iter().any(|s| s.writable && s.executable));
        }
    }

    #[test]
    fn invalid_universal_binaries_are_refused() {
        let ok = fat(false, &[(X86_64, standard())]);

        let mut zero = ok.clone();
        put(&mut zero, 4, &0u32.to_be_bytes());
        assert!(matches!(
            MachOParser.parse(&zero),
            Err(ParseError::Invalid(_))
        ));

        let mut many_arches = ok.clone();
        put(&mut many_arches, 4, &31u32.to_be_bytes());
        assert!(matches!(
            MachOParser.parse(&many_arches),
            Err(ParseError::TooLarge(_))
        ));

        let mut outside = ok.clone();
        put(&mut outside, 16, &u32::MAX.to_be_bytes());
        assert_eq!(MachOParser.parse(&outside), Err(ParseError::Truncated));

        let not_macho = fat(false, &[(X86_64, vec![0u8; 40])]);
        assert!(matches!(
            MachOParser.parse(&not_macho),
            Err(ParseError::Invalid(_))
        ));

        let nested = fat(false, &[(X86_64, fat(false, &[(X86_64, standard())]))]);
        assert!(matches!(
            MachOParser.parse(&nested),
            Err(ParseError::Invalid(_))
        ));
    }

    #[test]
    fn the_section_budget_is_shared_between_slices() {
        let slice = |n| build(true, false, X86_64, None, &[("__TEXT", 5, many(n))]);
        let fine = fat(false, &[(X86_64, slice(2000)), (ARM64, slice(2000))]);
        assert_eq!(MachOParser.parse(&fine).unwrap().sections.len(), 4000);
        let too_many = fat(false, &[(X86_64, slice(3000)), (ARM64, slice(3000))]);
        assert!(matches!(
            MachOParser.parse(&too_many),
            Err(ParseError::TooLarge(_))
        ));
    }

    #[test]
    fn random_mutations_never_panic() {
        let valids = [
            standard(),
            fat(
                false,
                &[
                    (X86_64, standard()),
                    (
                        ARM64,
                        build(
                            false,
                            true,
                            ARM64,
                            Some(1),
                            &[("__T", 5, vec![("__t", 0, 1, 1)])],
                        ),
                    ),
                ],
            ),
        ];
        let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for valid in &valids {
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
                let _ = MachOParser.parse(&data[..end]);
            }
        }
    }

    #[test]
    fn section_offsets_of_a_universal_binary_are_relative_to_the_whole_file() {
        for (is_64, slice_at) in [(false, 28u64), (true, 40u64)] {
            let slice = build(
                true,
                false,
                X86_64,
                None,
                &[("__TEXT", 5, vec![("__text", 0, 0x100, 0x20)])],
            );
            let info = MachOParser.parse(&fat(is_64, &[(X86_64, slice)])).unwrap();
            assert_eq!(
                info.sections[0].offset,
                slice_at + 0x100,
                "fat 64 bits : {is_64}"
            );
        }
        // Une tranche seule garde ses offsets.
        let thin = build(
            true,
            false,
            X86_64,
            None,
            &[("__TEXT", 5, vec![("__text", 0, 0x100, 0x20)])],
        );
        assert_eq!(MachOParser.parse(&thin).unwrap().sections[0].offset, 0x100);
    }
}
