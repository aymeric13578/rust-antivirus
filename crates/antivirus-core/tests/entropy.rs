use antivirus_core::application::commands::AnalyzeFileCommand;
use antivirus_core::application::domain::detection::{DetectionVerdict, Severity};
use antivirus_core::application::domain::file::FileType;
use antivirus_core::application::use_cases::{ContentAnalysis, FileAnalysis};
use antivirus_core::default_analyzer;

/// Table de noms : ".text" à l'indice 1, ".shstrtab" à l'indice 7.
const STRTAB: &[u8] = b"\0.text\0.shstrtab\0";

fn section(buf: &mut Vec<u8>, name: u32, kind: u32, flags: u64, offset: u64, size: u64) {
    buf.extend_from_slice(&name.to_le_bytes());
    buf.extend_from_slice(&kind.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&offset.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
    buf.extend_from_slice(&[0; 24]);
}

/// ELF64 x86_64 minimal : une section `.text` aux drapeaux donnés, qui contient `data`.
fn elf64(flags: u64, data: &[u8]) -> Vec<u8> {
    let strtab_at = 64 + data.len() as u64;
    let shoff = strtab_at + STRTAB.len() as u64;
    let mut b = Vec::new();
    b.extend_from_slice(b"\x7fELF\x02\x01\x01");
    b.extend_from_slice(&[0; 9]);
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&62u16.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&0x1000u64.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&shoff.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&64u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&64u16.to_le_bytes());
    b.extend_from_slice(&3u16.to_le_bytes());
    b.extend_from_slice(&2u16.to_le_bytes());
    assert_eq!(b.len(), 64);
    b.extend_from_slice(data);
    b.extend_from_slice(STRTAB);
    section(&mut b, 0, 0, 0, 0, 0);
    section(&mut b, 1, 1, flags, 64, data.len() as u64);
    section(&mut b, 7, 3, 0, strtab_at, STRTAB.len() as u64);
    b
}

fn random(len: usize) -> Vec<u8> {
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 24) as u8
        })
        .collect()
}

fn analyze(bytes: &[u8]) -> FileAnalysis {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sample.bin");
    std::fs::write(&file, bytes).unwrap();
    default_analyzer()
        .execute(AnalyzeFileCommand { path: file })
        .unwrap()
}

#[test]
fn a_high_entropy_executable_section_is_reported_as_suspicious() {
    let analysis = analyze(&elf64(6, &random(4096))); // ALLOC | EXECINSTR
    assert_eq!(analysis.file_type, FileType::Elf);
    assert_eq!(analysis.content_analysis, ContentAnalysis::Performed);
    assert!(matches!(
        analysis.verdict,
        DetectionVerdict::Detected { ref threat_name, score }
            if threat_name == "Heuristic.HighEntropyExecutableSection" && score.value() == 30
    ));
    assert_eq!(analysis.verdict.severity(), Some(Severity::Suspicious));
}

#[test]
fn a_low_entropy_executable_section_is_not_detected() {
    assert_eq!(
        analyze(&elf64(6, &[0x90; 4096])).verdict,
        DetectionVerdict::NotDetected
    );
}

#[test]
fn high_entropy_data_in_a_non_executable_section_is_not_detected() {
    assert_eq!(
        analyze(&elf64(2, &random(4096))).verdict,
        DetectionVerdict::NotDetected
    ); // ALLOC seul
}
