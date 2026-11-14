use antivirus_domain::detection::ThreatScore;
use antivirus_domain::executable::{ExecutableInfo, ExecutableSection};

use super::rules::{Finding, HeuristicRule};

/// Au-dessus, une section exécutable ressemble à du code compressé ou chiffré (bits par octet).
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
/// En dessous, l'entropie d'une section n'est pas significative.
pub const MIN_SECTION_BYTES: u64 = 1024;
/// Nombre total d'octets analysés par fichier (voir ADR-029).
pub const DEFAULT_BUDGET_BYTES: u64 = 64 * 1024 * 1024;

const SCORE: ThreatScore = match ThreatScore::new(30) {
    Ok(score) => score,
    Err(_) => panic!("score invalide"),
};

/// Entropie de Shannon en bits par octet : 0 (constant) à 8 (uniforme).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn section_bytes<'a>(content: &'a [u8], section: &ExecutableSection) -> Option<&'a [u8]> {
    let start = usize::try_from(section.offset).ok()?;
    let end = usize::try_from(section.offset.checked_add(section.size)?).ok()?;
    content.get(start..end)
}

/// Section exécutable à forte entropie : indice de code packé ou chiffré.
#[derive(Debug, Clone, Copy)]
pub struct HighEntropyExecutableSection {
    budget: u64,
}

impl HighEntropyExecutableSection {
    pub fn new() -> Self {
        Self {
            budget: DEFAULT_BUDGET_BYTES,
        }
    }

    #[must_use]
    pub fn with_budget(mut self, bytes: u64) -> Self {
        self.budget = bytes;
        self
    }
}

impl Default for HighEntropyExecutableSection {
    fn default() -> Self {
        Self::new()
    }
}

impl HeuristicRule for HighEntropyExecutableSection {
    /// Sans le contenu, aucune entropie n'est calculable.
    fn evaluate(&self, _info: &ExecutableInfo) -> Option<Finding> {
        None
    }

    fn evaluate_with_content(&self, info: &ExecutableInfo, content: &[u8]) -> Option<Finding> {
        let mut remaining = self.budget;
        for section in info
            .sections
            .iter()
            .filter(|s| s.executable && s.size >= MIN_SECTION_BYTES)
        {
            let Some(bytes) = section_bytes(content, section) else {
                continue;
            };
            let len = bytes.len() as u64;
            if len > remaining {
                break;
            }
            remaining -= len;
            if shannon_entropy(bytes) >= HIGH_ENTROPY_THRESHOLD {
                return Some(Finding {
                    threat_name: "Heuristic.HighEntropyExecutableSection",
                    score: SCORE,
                });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use antivirus_domain::executable::{CpuArchitecture, Endianness};
    use antivirus_domain::file::FileType;

    use super::*;

    fn random(len: usize) -> Vec<u8> {
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed >> 24) as u8
            })
            .collect()
    }

    /// Sections : (exécutable, offset, taille).
    fn info(sections: &[(bool, u64, u64)]) -> ExecutableInfo {
        ExecutableInfo {
            format: FileType::Elf,
            architecture: CpuArchitecture::X86_64,
            endianness: Endianness::Little,
            bits: 64,
            entry_point: 0,
            sections: sections
                .iter()
                .map(|&(executable, offset, size)| ExecutableSection {
                    name: ".s".into(),
                    kind: 1,
                    flags: 0,
                    offset,
                    size,
                    writable: false,
                    executable,
                })
                .collect(),
        }
    }

    fn check(sections: &[(bool, u64, u64)], content: &[u8]) -> Option<Finding> {
        HighEntropyExecutableSection::new().evaluate_with_content(&info(sections), content)
    }

    #[test]
    fn entropy_has_the_expected_values() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[7; 1000]), 0.0);
        let uniform: Vec<u8> = (0..=255u8).cycle().take(256 * 8).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-9);
        let two: Vec<u8> = [0u8, 1].iter().copied().cycle().take(1000).collect();
        assert!((shannon_entropy(&two) - 1.0).abs() < 1e-9);
        assert!(shannon_entropy(&random(8192)) > 7.9);
    }

    #[test]
    fn a_high_entropy_executable_section_is_found() {
        let finding = check(&[(true, 0, 4096)], &random(4096)).unwrap();
        assert_eq!(
            finding.threat_name,
            "Heuristic.HighEntropyExecutableSection"
        );
        assert_eq!(finding.score.value(), 30);
    }

    #[test]
    fn high_entropy_in_a_non_executable_section_is_ignored() {
        assert_eq!(check(&[(false, 0, 4096)], &random(4096)), None);
    }

    #[test]
    fn a_low_entropy_executable_section_is_ignored() {
        assert_eq!(check(&[(true, 0, 4096)], &[0x90; 4096]), None);
    }

    #[test]
    fn a_section_below_the_minimum_size_is_ignored() {
        assert_eq!(
            check(&[(true, 0, MIN_SECTION_BYTES - 1)], &random(4096)),
            None
        );
        assert!(check(&[(true, 0, MIN_SECTION_BYTES)], &random(4096)).is_some());
    }

    #[test]
    fn sections_outside_the_file_or_overflowing_are_ignored_not_fatal() {
        let content = random(2048);
        for section in [
            (true, 4000, 2048),
            (true, u64::MAX, 2048),
            (true, 1, u64::MAX),
            (true, 0, 4096),
        ] {
            assert_eq!(check(&[section], &content), None, "{section:?}");
        }
        // Une section invalide n'empêche pas d'examiner les suivantes.
        assert!(check(&[(true, u64::MAX, 2048), (true, 0, 2048)], &content).is_some());
    }

    #[test]
    fn the_budget_bounds_the_work_even_with_overlapping_sections() {
        let content = random(4096);
        let sections = [(true, 0, 4096), (true, 0, 4096)];
        let rule = HighEntropyExecutableSection::new().with_budget(4095);
        assert_eq!(rule.evaluate_with_content(&info(&sections), &content), None);
        let rule = HighEntropyExecutableSection::new().with_budget(4096);
        assert!(
            rule.evaluate_with_content(&info(&sections), &content)
                .is_some()
        );
    }

    #[test]
    fn without_the_content_nothing_is_found() {
        assert_eq!(
            HighEntropyExecutableSection::new().evaluate(&info(&[(true, 0, 4096)])),
            None
        );
    }
}
