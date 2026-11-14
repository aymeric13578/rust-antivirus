//! Invariants communs aux parseurs : un résultat `Ok` doit toujours être sain.
use antivirus_application::ports::ExecutableFormatParser;

pub fn check(parser: &dyn ExecutableFormatParser, data: &[u8], max_sections: usize) {
    let first = parser.parse(data);
    // Déterminisme : deux analyses du même contenu donnent le même résultat.
    assert_eq!(first, parser.parse(data), "résultat non déterministe");

    if let Ok(info) = first {
        assert_eq!(info.format, parser.format());
        assert!(info.bits == 32 || info.bits == 64, "bits = {}", info.bits);
        assert!(info.sections.len() <= max_sections, "{} sections", info.sections.len());
        for s in &info.sections {
            assert!(s.name.chars().count() <= 64, "nom trop long");
            assert!(!s.name.chars().any(char::is_control), "caractère de contrôle dans un nom");
        }
    }
}
