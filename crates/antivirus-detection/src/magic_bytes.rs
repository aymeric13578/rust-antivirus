use antivirus_application::ports::FileTypeDetector;
use antivirus_domain::file::FileType;

use crate::executable_formats::MAX_FAT_ARCHES;

/// Détecteur de format par « magic bytes ».
///
/// Limite connue : tout fichier commençant par `MZ` est classé `Pe`, y compris un ancien
/// exécutable DOS ; c'est `PeParser` qui vérifie la vraie structure.
#[derive(Debug, Default, Clone, Copy)]
pub struct MagicBytesDetector;

const ELF: &[u8] = &[0x7F, b'E', b'L', b'F'];
const PE: &[u8] = b"MZ";
const MACHO: [&[u8]; 4] = [
    &[0xFE, 0xED, 0xFA, 0xCE], // 32 bits, big-endian
    &[0xFE, 0xED, 0xFA, 0xCF], // 64 bits, big-endian
    &[0xCE, 0xFA, 0xED, 0xFE], // 32 bits, little-endian
    &[0xCF, 0xFA, 0xED, 0xFE], // 64 bits, little-endian
];
const FAT: [&[u8]; 2] = [&[0xCA, 0xFE, 0xBA, 0xBE], &[0xCA, 0xFE, 0xBA, 0xBF]];
const ZIP: [&[u8]; 2] = [b"PK\x03\x04", b"PK\x05\x06"]; // normal, archive vide
const SCRIPT: &[u8] = b"#!";

/// CAFEBABE est aussi la signature d'une classe Java. Un binaire universel Mach-O annonce ensuite
/// un petit nombre d'architectures ; une classe Java a une version >= 45 à cet emplacement.
fn is_universal_mach_o(header: &[u8]) -> bool {
    FAT.iter().any(|m| header.starts_with(m))
        && header
            .get(4..8)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_be_bytes)
            .is_some_and(|count| (1..=MAX_FAT_ARCHES).contains(&count))
}

impl FileTypeDetector for MagicBytesDetector {
    fn detect(&self, header: &[u8]) -> FileType {
        if header.starts_with(ELF) {
            FileType::Elf
        } else if header.starts_with(PE) {
            FileType::Pe
        } else if MACHO.iter().any(|m| header.starts_with(m)) || is_universal_mach_o(header) {
            FileType::MachO
        } else if ZIP.iter().any(|m| header.starts_with(m)) {
            FileType::Zip
        } else if header.starts_with(SCRIPT) {
            FileType::Script
        } else {
            FileType::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detect(bytes: &[u8]) -> FileType {
        MagicBytesDetector.detect(bytes)
    }

    #[test]
    fn detects_elf() {
        assert_eq!(detect(&[0x7F, b'E', b'L', b'F', 2, 1, 1]), FileType::Elf);
    }

    #[test]
    fn detects_pe_from_mz() {
        assert_eq!(detect(b"MZ\x90\x00"), FileType::Pe);
    }

    #[test]
    fn detects_macho_in_both_endiannesses() {
        assert_eq!(detect(&[0xCF, 0xFA, 0xED, 0xFE, 0, 0]), FileType::MachO);
        assert_eq!(detect(&[0xFE, 0xED, 0xFA, 0xCF, 0, 0]), FileType::MachO);
    }

    #[test]
    fn detects_zip() {
        assert_eq!(detect(b"PK\x03\x04rest"), FileType::Zip);
    }

    #[test]
    fn detects_script() {
        assert_eq!(detect(b"#!/bin/sh\necho hi"), FileType::Script);
    }

    #[test]
    fn plain_text_is_unknown() {
        assert_eq!(detect(b"hello world"), FileType::Unknown);
    }

    #[test]
    fn empty_header_is_unknown() {
        assert_eq!(detect(&[]), FileType::Unknown);
    }

    #[test]
    fn truncated_magic_is_unknown() {
        assert_eq!(detect(&[0x7F, b'E', b'L']), FileType::Unknown);
    }

    #[test]
    fn cafebabe_without_a_count_is_still_unknown() {
        assert_eq!(detect(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0]), FileType::Unknown);
    }

    #[test]
    fn a_universal_binary_is_detected_by_its_architecture_count() {
        assert_eq!(
            detect(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2]),
            FileType::MachO
        );
        assert_eq!(
            detect(&[0xCA, 0xFE, 0xBA, 0xBF, 0, 0, 0, 1]),
            FileType::MachO
        );
    }

    #[test]
    fn the_architecture_count_bounds_are_exact() {
        let with_count = |n: u8| detect(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, n]);
        assert_eq!(with_count(0), FileType::Unknown);
        assert_eq!(with_count(MAX_FAT_ARCHES as u8), FileType::MachO);
        assert_eq!(with_count(MAX_FAT_ARCHES as u8 + 1), FileType::Unknown);
    }

    #[test]
    fn a_java_class_is_not_mistaken_for_a_universal_binary() {
        // minor 0, major 52 (Java 8)
        assert_eq!(
            detect(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52]),
            FileType::Unknown
        );
    }
}
