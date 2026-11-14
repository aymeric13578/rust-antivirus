use antivirus_application::error::DetectionError;
use antivirus_application::ports::ExecutableFormatParser;
use antivirus_domain::file::FileType;

use super::elf::ElfParser;
use super::pe::PeParser;

/// Choisit le parseur d'après le format (Factory, voir ADR-021).
pub struct ParserRegistry {
    parsers: Vec<Box<dyn ExecutableFormatParser>>,
}

impl ParserRegistry {
    /// Refuse deux parseurs déclarés pour le même format.
    pub fn new(parsers: Vec<Box<dyn ExecutableFormatParser>>) -> Result<Self, DetectionError> {
        for (i, a) in parsers.iter().enumerate() {
            if parsers[..i].iter().any(|b| b.format() == a.format()) {
                return Err(DetectionError::Failed {
                    strategy: "registry",
                    reason: format!("deux parseurs pour le format {}", a.format().name()),
                });
            }
        }
        Ok(Self { parsers })
    }

    /// Les parseurs disponibles aujourd'hui : ELF et PE. Mach-O s'ajoutera ici.
    pub fn standard() -> Self {
        Self {
            parsers: vec![Box::new(ElfParser), Box::new(PeParser)],
        }
    }

    pub fn parser_for(&self, format: FileType) -> Option<&dyn ExecutableFormatParser> {
        self.parsers
            .iter()
            .find(|p| p.format() == format)
            .map(|p| &**p)
    }
}

#[cfg(test)]
mod tests {
    use antivirus_application::ports::ParseError;
    use antivirus_domain::executable::ExecutableInfo;

    use super::*;

    struct Stub(FileType);

    impl ExecutableFormatParser for Stub {
        fn format(&self) -> FileType {
            self.0
        }

        fn parse(&self, _content: &[u8]) -> Result<ExecutableInfo, ParseError> {
            Err(ParseError::NotThisFormat)
        }
    }

    #[test]
    fn finds_the_parser_of_a_format() {
        let registry = ParserRegistry::new(vec![
            Box::new(Stub(FileType::Pe)),
            Box::new(Stub(FileType::Elf)),
        ])
        .unwrap();
        assert_eq!(
            registry.parser_for(FileType::Elf).map(|p| p.format()),
            Some(FileType::Elf)
        );
        assert_eq!(
            registry.parser_for(FileType::Pe).map(|p| p.format()),
            Some(FileType::Pe)
        );
    }

    #[test]
    fn an_unknown_format_has_no_parser() {
        let registry = ParserRegistry::new(vec![Box::new(Stub(FileType::Elf))]).unwrap();
        assert!(registry.parser_for(FileType::Zip).is_none());
        assert!(registry.parser_for(FileType::Unknown).is_none());
    }

    #[test]
    fn two_parsers_for_the_same_format_are_refused() {
        let result = ParserRegistry::new(vec![
            Box::new(Stub(FileType::Elf)),
            Box::new(Stub(FileType::Elf)),
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn the_standard_registry_knows_elf_and_pe_but_not_mach_o_yet() {
        let registry = ParserRegistry::standard();
        assert!(registry.parser_for(FileType::Elf).is_some());
        assert!(registry.parser_for(FileType::Pe).is_some());
        assert!(registry.parser_for(FileType::MachO).is_none());
    }
}
