use antivirus_application::ports::ExecutableFormatParser;
use antivirus_detection::ElfParser;

#[test]
#[ignore = "dépend de la machine : lancer à la main"]
fn describes_the_real_ls_binary() {
    let data = std::fs::read("/bin/ls").unwrap();
    let info = ElfParser.parse(&data).unwrap();
    println!("{} {}-bit, entrée {:#x}", info.architecture.name(), info.bits, info.entry_point);
    for s in &info.sections {
        println!("  {:<20} type {:>2} flags {:#x} taille {}", s.name, s.kind, s.flags, s.size);
    }
    assert!(info.sections.iter().any(|s| s.name == ".text"));
}
