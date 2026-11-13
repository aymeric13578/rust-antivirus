use antivirus_application::ports::{DetectionStrategy, DetectionSubject, ExecutableFormatParser};
use antivirus_detection::{ElfParser, ExecutableHeuristicStrategy, ParserRegistry};
use antivirus_domain::file::{FileDigests, FilePath, FileSize, FileType};

#[test]
#[ignore = "dépend de la machine : lancer à la main"]
fn describes_the_real_ls_binary_and_runs_the_heuristics() {
    let data = std::fs::read("/bin/ls").unwrap();
    let info = ElfParser.parse(&data).unwrap();
    println!(
        "{} {}-bit, entrée {:#x}",
        info.architecture.name(),
        info.bits,
        info.entry_point
    );
    for s in &info.sections {
        println!(
            "  {:<20} type {:>2} flags {:#x} écrivable {} exécutable {}",
            s.name, s.kind, s.flags, s.writable, s.executable
        );
    }
    assert!(
        info.sections
            .iter()
            .any(|s| s.name == ".text" && s.executable && !s.writable)
    );

    let strategy = ExecutableHeuristicStrategy::with_default_rules(ParserRegistry::standard());
    let path = FilePath::new("/bin/ls").unwrap();
    let digests = FileDigests::from_raw([0; 32], [0; 32]);
    let verdict = strategy
        .inspect(&DetectionSubject {
            path: &path,
            size: FileSize::new(data.len() as u64),
            file_type: FileType::Elf,
            digests: &digests,
            content: Some(&data),
        })
        .unwrap();
    println!("verdict heuristique : {verdict:?}");
}
