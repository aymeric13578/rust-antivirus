use antivirus_domain::detection::ThreatScore;
use antivirus_domain::executable::ExecutableInfo;

/// Ce qu'une règle a trouvé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub threat_name: &'static str,
    pub score: ThreatScore,
}

/// Une règle heuristique : indépendante du format, elle ne lit qu'un `ExecutableInfo`.
pub trait HeuristicRule: Send + Sync {
    fn evaluate(&self, info: &ExecutableInfo) -> Option<Finding>;

    /// Version qui voit aussi le contenu complet du fichier. Par défaut : `evaluate`.
    fn evaluate_with_content(&self, info: &ExecutableInfo, _content: &[u8]) -> Option<Finding> {
        self.evaluate(info)
    }
}

const WX_SCORE: ThreatScore = match ThreatScore::new(40) {
    Ok(score) => score,
    Err(_) => panic!("score invalide"),
};

/// Section à la fois écrivable et exécutable : typique du code qui se modifie lui-même
/// (packers, injecteurs), mais aussi de certains compilateurs à la volée légitimes.
#[derive(Debug, Default, Clone, Copy)]
pub struct WritableExecutableSection;

impl HeuristicRule for WritableExecutableSection {
    fn evaluate(&self, info: &ExecutableInfo) -> Option<Finding> {
        info.sections
            .iter()
            .any(|s| s.writable && s.executable)
            .then_some(Finding {
                threat_name: "Heuristic.WritableExecutableSection",
                score: WX_SCORE,
            })
    }
}

#[cfg(test)]
mod tests {
    use antivirus_domain::executable::{
        CpuArchitecture, Endianness, ExecutableInfo, ExecutableSection,
    };
    use antivirus_domain::file::FileType;

    use super::*;

    fn info(sections: &[(bool, bool)]) -> ExecutableInfo {
        ExecutableInfo {
            format: FileType::Elf,
            architecture: CpuArchitecture::X86_64,
            endianness: Endianness::Little,
            bits: 64,
            entry_point: 0,
            sections: sections
                .iter()
                .map(|&(writable, executable)| ExecutableSection {
                    name: String::new(),
                    kind: 1,
                    flags: 0,
                    offset: 0,
                    size: 0,
                    writable,
                    executable,
                })
                .collect(),
        }
    }

    #[test]
    fn a_writable_and_executable_section_is_found() {
        let finding = WritableExecutableSection.evaluate(&info(&[(false, true), (true, true)]));
        assert_eq!(
            finding.map(|f| (f.threat_name, f.score.value())),
            Some(("Heuristic.WritableExecutableSection", 40))
        );
    }

    #[test]
    fn writable_alone_or_executable_alone_is_not_flagged() {
        assert_eq!(
            WritableExecutableSection.evaluate(&info(&[(true, false), (false, true)])),
            None
        );
        assert_eq!(WritableExecutableSection.evaluate(&info(&[])), None);
    }
}
