use crate::file::FileType;

/// Architecture de processeur visée par un exécutable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CpuArchitecture {
    X86,
    X86_64,
    Arm,
    Aarch64,
    /// Identifiant de machine du format, non reconnu.
    Unknown(u16),
}

impl CpuArchitecture {
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm => "arm",
            Self::Aarch64 => "aarch64",
            Self::Unknown(_) => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endianness {
    Little,
    Big,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableSection {
    /// Nom assaini (jamais de caractère de contrôle), vide si illisible.
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub offset: u64,
    pub size: u64,
    /// Section écrivable une fois chargée en mémoire (posé par le parseur du format).
    pub writable: bool,
    /// Section exécutable une fois chargée en mémoire (posé par le parseur du format).
    pub executable: bool,
}

/// Description d'un exécutable, indépendante du format. Aucun verdict ici.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableInfo {
    pub format: FileType,
    pub architecture: CpuArchitecture,
    pub endianness: Endianness,
    /// 32 ou 64.
    pub bits: u8,
    pub entry_point: u64,
    pub sections: Vec<ExecutableSection>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn architecture_names_are_stable() {
        assert_eq!(CpuArchitecture::X86_64.name(), "x86_64");
        assert_eq!(CpuArchitecture::Aarch64.name(), "aarch64");
        assert_eq!(CpuArchitecture::Unknown(999).name(), "unknown");
    }
}
