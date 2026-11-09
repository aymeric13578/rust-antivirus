use antivirus_application::ports::FileTypeDetector;
use antivirus_domain::file::FileType;

/// Détecteur de format par « magic bytes ».
///
/// Limite connue : tout fichier commençant par `MZ` est classé `Pe`,
/// y compris un ancien exécutable DOS. Une vérification de l'en-tête PE
/// complet viendra avec l'analyse des formats exécutables.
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
const ZIP: [&[u8]; 2] = [b"PK\x03\x04", b"PK\x05\x06"]; // normal, archive vide
const SCRIPT: &[u8] = b"#!";

impl FileTypeDetector for MagicBytesDetector {
    fn detect(&self, header: &[u8]) -> FileType {
        if header.starts_with(ELF) {
            FileType::Elf
        } else if header.starts_with(PE) {
            FileType::Pe
        } else if MACHO.iter().any(|m| header.starts_with(m)) {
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
    fn java_class_signature_is_ambiguous_so_unknown() {
        assert_eq!(detect(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0]), FileType::Unknown);
    }
}
