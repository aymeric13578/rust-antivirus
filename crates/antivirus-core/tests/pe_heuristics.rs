use antivirus_core::application::commands::AnalyzeFileCommand;
use antivirus_core::application::domain::detection::{DetectionVerdict, Severity};
use antivirus_core::application::domain::file::FileType;
use antivirus_core::application::ports::ParseError;
use antivirus_core::application::use_cases::{ContentAnalysis, FileAnalysis};
use antivirus_core::default_analyzer;

/// PE32+ x86_64 minimal avec une section `.text` aux caractéristiques données.
fn pe64(characteristics: u32) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[..2].copy_from_slice(b"MZ");
    b[0x3C..0x40].copy_from_slice(&64u32.to_le_bytes());
    b.extend_from_slice(b"PE\0\0");
    b.extend_from_slice(&0x8664u16.to_le_bytes()); // machine
    b.extend_from_slice(&1u16.to_le_bytes()); // nombre de sections
    b.extend_from_slice(&[0; 12]);
    b.extend_from_slice(&112u16.to_le_bytes()); // taille de l'en-tête optionnel
    b.extend_from_slice(&0x0022u16.to_le_bytes());
    let mut optional = vec![0u8; 112];
    optional[..2].copy_from_slice(&0x20Bu16.to_le_bytes());
    optional[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
    b.extend_from_slice(&optional);
    b.extend_from_slice(b".text\0\0\0");
    b.extend_from_slice(&[0; 8]); // VirtualSize, VirtualAddress
    b.extend_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    b.extend_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData
    b.extend_from_slice(&[0; 12]);
    b.extend_from_slice(&characteristics.to_le_bytes());
    b
}

fn analyze(bytes: &[u8]) -> FileAnalysis {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sample.exe");
    std::fs::write(&file, bytes).unwrap();
    default_analyzer()
        .execute(AnalyzeFileCommand { path: file })
        .unwrap()
}

#[test]
fn a_writable_executable_pe_section_is_reported_as_suspicious() {
    let analysis = analyze(&pe64(0xE000_0020));
    assert_eq!(analysis.file_type, FileType::Pe);
    assert_eq!(analysis.content_analysis, ContentAnalysis::Performed);
    assert!(matches!(
        analysis.verdict,
        DetectionVerdict::Detected { ref threat_name, score }
            if threat_name == "Heuristic.WritableExecutableSection" && score.value() == 40
    ));
    assert_eq!(analysis.verdict.severity(), Some(Severity::Suspicious));
}

#[test]
fn a_normal_pe_is_fully_analyzed_and_not_detected() {
    let analysis = analyze(&pe64(0x6000_0020));
    assert_eq!(analysis.verdict, DetectionVerdict::NotDetected);
    assert_eq!(analysis.content_analysis, ContentAnalysis::Performed);
}

#[test]
fn an_mz_file_without_pe_structure_is_reported_unreadable_not_detected() {
    let mut dos = vec![0u8; 64];
    dos[..2].copy_from_slice(b"MZ");
    let analysis = analyze(&dos);
    assert_eq!(analysis.file_type, FileType::Pe);
    assert_eq!(analysis.verdict, DetectionVerdict::NotDetected);
    assert_eq!(
        analysis.content_analysis,
        ContentAnalysis::Unparseable(ParseError::NotThisFormat)
    );
}
