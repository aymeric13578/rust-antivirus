use antivirus_core::application::commands::AnalyzeFileCommand;
use antivirus_core::application::domain::detection::{DetectionVerdict, Severity};
use antivirus_core::application::domain::file::FileType;
use antivirus_core::default_analyzer;

/// Table de noms : "\0.wx\0.shstrtab\0" (".wx" à l'indice 1, ".shstrtab" à l'indice 5).
const STRTAB: &[u8] = b"\0.wx\0.shstrtab\0";

fn section(buf: &mut Vec<u8>, name: u32, kind: u32, flags: u64, offset: u64, size: u64) {
    buf.extend_from_slice(&name.to_le_bytes());
    buf.extend_from_slice(&kind.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&offset.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
    buf.extend_from_slice(&[0; 24]); // link, info, alignement, taille d'entrée
}

/// ELF64 little-endian x86_64 minimal, avec une section `.wx` aux drapeaux donnés.
fn elf64(flags: u64) -> Vec<u8> {
    let shoff = 64 + STRTAB.len() as u64;
    let mut b = Vec::new();
    b.extend_from_slice(b"\x7fELF\x02\x01\x01");
    b.extend_from_slice(&[0; 9]);
    b.extend_from_slice(&2u16.to_le_bytes()); // type
    b.extend_from_slice(&62u16.to_le_bytes()); // machine
    b.extend_from_slice(&1u32.to_le_bytes()); // version
    b.extend_from_slice(&0x1000u64.to_le_bytes()); // point d'entrée
    b.extend_from_slice(&0u64.to_le_bytes()); // phoff
    b.extend_from_slice(&shoff.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // flags
    b.extend_from_slice(&64u16.to_le_bytes()); // ehsize
    b.extend_from_slice(&0u16.to_le_bytes()); // phentsize
    b.extend_from_slice(&0u16.to_le_bytes()); // phnum
    b.extend_from_slice(&64u16.to_le_bytes()); // shentsize
    b.extend_from_slice(&3u16.to_le_bytes()); // shnum
    b.extend_from_slice(&2u16.to_le_bytes()); // shstrndx
    assert_eq!(b.len(), 64);
    b.extend_from_slice(STRTAB);
    section(&mut b, 0, 0, 0, 0, 0);
    section(&mut b, 1, 1, flags, 0, 0);
    section(&mut b, 5, 3, 0, 64, STRTAB.len() as u64);
    b
}

fn analyze(bytes: &[u8]) -> (FileType, DetectionVerdict) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sample.bin");
    std::fs::write(&file, bytes).unwrap();
    let analysis = default_analyzer()
        .execute(AnalyzeFileCommand { path: file })
        .unwrap();
    (analysis.file_type, analysis.verdict)
}

#[test]
fn a_writable_executable_section_is_reported_as_suspicious() {
    // SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR
    let (file_type, verdict) = analyze(&elf64(7));
    assert_eq!(file_type, FileType::Elf);
    assert!(matches!(
        verdict,
        DetectionVerdict::Detected { ref threat_name, score }
            if threat_name == "Heuristic.WritableExecutableSection" && score.value() == 40
    ));
    assert_eq!(verdict.severity(), Some(Severity::Suspicious));
}

#[test]
fn an_executable_but_not_writable_section_is_not_detected() {
    let (_, verdict) = analyze(&elf64(6)); // ALLOC | EXECINSTR
    assert_eq!(verdict, DetectionVerdict::NotDetected);
}

#[test]
fn a_writable_but_not_executable_section_is_not_detected() {
    let (_, verdict) = analyze(&elf64(3)); // WRITE | ALLOC
    assert_eq!(verdict, DetectionVerdict::NotDetected);
}

#[test]
fn a_truncated_elf_is_reported_as_unreadable_not_as_a_detection() {
    use antivirus_core::application::ports::ParseError;
    use antivirus_core::application::use_cases::ContentAnalysis;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("broken.elf");
    std::fs::write(&file, b"\x7fELF\x02\x01\x01\x00").unwrap();
    let analysis = default_analyzer()
        .execute(AnalyzeFileCommand { path: file })
        .unwrap();
    assert_eq!(analysis.file_type, FileType::Elf);
    assert_eq!(analysis.verdict, DetectionVerdict::NotDetected);
    assert_eq!(
        analysis.content_analysis,
        ContentAnalysis::Unparseable(ParseError::Truncated)
    );
}

#[test]
fn a_valid_elf_is_fully_analyzed() {
    use antivirus_core::application::use_cases::ContentAnalysis;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ok.elf");
    std::fs::write(&file, elf64(6)).unwrap();
    let analysis = default_analyzer()
        .execute(AnalyzeFileCommand { path: file })
        .unwrap();
    assert_eq!(analysis.content_analysis, ContentAnalysis::Performed);
}
