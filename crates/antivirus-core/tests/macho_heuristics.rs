use antivirus_core::application::commands::AnalyzeFileCommand;
use antivirus_core::application::domain::detection::{DetectionVerdict, Severity};
use antivirus_core::application::domain::file::FileType;
use antivirus_core::application::use_cases::{ContentAnalysis, FileAnalysis};
use antivirus_core::default_analyzer;

/// Mach-O 64 bits little endian x86_64 avec un segment `__TEXT` de protection `initprot`.
fn macho64(initprot: u32) -> Vec<u8> {
    let mut seg = [0u8; 16];
    seg[..6].copy_from_slice(b"__TEXT");
    let mut name = [0u8; 16];
    name[..6].copy_from_slice(b"__text");

    let mut cmds = Vec::new();
    cmds.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    cmds.extend_from_slice(&152u32.to_le_bytes()); // 72 + 80
    cmds.extend_from_slice(&seg);
    cmds.extend_from_slice(&[0u8; 32]); // vmaddr, vmsize, fileoff, filesize
    cmds.extend_from_slice(&7u32.to_le_bytes()); // maxprot
    cmds.extend_from_slice(&initprot.to_le_bytes());
    cmds.extend_from_slice(&1u32.to_le_bytes()); // nsects
    cmds.extend_from_slice(&0u32.to_le_bytes()); // flags
    cmds.extend_from_slice(&name);
    cmds.extend_from_slice(&seg);
    cmds.extend_from_slice(&[0u8; 16]); // addr, size
    cmds.extend_from_slice(&[0u8; 32]); // offset, align, reloff, nreloc, flags, reserved1..3
    assert_eq!(cmds.len(), 152);

    let mut b = vec![0xCF, 0xFA, 0xED, 0xFE];
    b.extend_from_slice(&0x0100_0007u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&2u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes()); // ncmds
    b.extend_from_slice(&152u32.to_le_bytes()); // sizeofcmds
    b.extend_from_slice(&[0u8; 8]); // flags, reserved
    b.extend_from_slice(&cmds);
    b
}

/// Binaire universel à une seule tranche.
fn universal(thin: &[u8]) -> Vec<u8> {
    let mut b = vec![0xCA, 0xFE, 0xBA, 0xBE];
    b.extend_from_slice(&1u32.to_be_bytes());
    b.extend_from_slice(&0x0100_0007u32.to_be_bytes());
    b.extend_from_slice(&0u32.to_be_bytes());
    b.extend_from_slice(&28u32.to_be_bytes()); // offset de la tranche
    b.extend_from_slice(&u32::try_from(thin.len()).unwrap().to_be_bytes());
    b.extend_from_slice(&0u32.to_be_bytes()); // align
    b.extend_from_slice(thin);
    b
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
fn a_writable_executable_mach_o_section_is_reported_as_suspicious() {
    let analysis = analyze(&macho64(7));
    assert_eq!(analysis.file_type, FileType::MachO);
    assert_eq!(analysis.content_analysis, ContentAnalysis::Performed);
    assert_eq!(analysis.verdict.severity(), Some(Severity::Suspicious));
}

#[test]
fn a_normal_mach_o_is_fully_analyzed_and_not_detected() {
    let analysis = analyze(&macho64(5));
    assert_eq!(analysis.file_type, FileType::MachO);
    assert_eq!(analysis.verdict, DetectionVerdict::NotDetected);
    assert_eq!(analysis.content_analysis, ContentAnalysis::Performed);
}

#[test]
fn a_universal_binary_is_detected_and_its_slices_are_inspected() {
    let analysis = analyze(&universal(&macho64(7)));
    assert_eq!(analysis.file_type, FileType::MachO);
    assert_eq!(analysis.verdict.severity(), Some(Severity::Suspicious));
}

#[test]
fn a_java_class_is_neither_detected_nor_reported_unreadable() {
    let analysis = analyze(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52, 0, 0]);
    assert_eq!(analysis.file_type, FileType::Unknown);
    assert_eq!(analysis.verdict, DetectionVerdict::NotDetected);
    assert_eq!(analysis.content_analysis, ContentAnalysis::Performed);
}
