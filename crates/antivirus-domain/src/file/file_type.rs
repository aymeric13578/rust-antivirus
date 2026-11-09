/// Format d'un fichier, identifié par son CONTENU (jamais par son extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileType {
    Elf,
    Pe,
    MachO,
    Zip,
    Script,
    Unknown,
}

impl FileType {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::Pe => "pe",
            Self::MachO => "mach-o",
            Self::Zip => "zip",
            Self::Script => "script",
            Self::Unknown => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_stable() {
        assert_eq!(FileType::Elf.name(), "elf");
        assert_eq!(FileType::Unknown.name(), "unknown");
    }
}
