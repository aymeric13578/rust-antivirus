use std::process::ExitCode;

use antivirus_core::application::commands::AnalyzeFileCommand;
use antivirus_core::application::domain::detection::DetectionVerdict;
use antivirus_core::application::use_cases::FileAnalysis;
use antivirus_core::default_analyzer;

fn main() -> ExitCode {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let mut args = std::env::args_os().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        eprintln!("usage : antivirus-cli <fichier>");
        return ExitCode::from(2);
    };

    match default_analyzer().execute(AnalyzeFileCommand { path: path.into() }) {
        Ok(analysis) => {
            println!("{}", render(&analysis));
            if analysis.verdict.is_detected() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("erreur : {e}");
            ExitCode::from(2)
        }
    }
}

fn render(a: &FileAnalysis) -> String {
    let verdict = match &a.verdict {
        DetectionVerdict::Detected { threat_name, score } => {
            format!(
                "MENACE DÉTECTÉE : {threat_name} (score {}/100)",
                score.value()
            )
        }
        DetectionVerdict::NotDetected => {
            "Aucune détection (cela ne garantit pas que le fichier soit sûr)".to_string()
        }
    };
    format!(
        "Fichier : {}\nTaille  : {}\nFormat  : {}\nSHA-256 : {}\nBLAKE3  : {}\nVerdict : {verdict}",
        a.path,
        a.size,
        a.file_type.name(),
        a.digests.sha256.to_hex(),
        a.digests.blake3.to_hex(),
    )
}

#[cfg(test)]
mod tests {
    use antivirus_core::application::domain::file::{FileDigests, FilePath, FileSize, FileType};

    use super::*;

    fn analysis(verdict: DetectionVerdict) -> FileAnalysis {
        FileAnalysis {
            path: FilePath::new("/tmp/x").unwrap(),
            size: FileSize::new(3),
            file_type: FileType::Unknown,
            digests: FileDigests::from_raw([0; 32], [0; 32]),
            verdict,
        }
    }

    #[test]
    fn not_detected_never_claims_the_file_is_safe() {
        let text = render(&analysis(DetectionVerdict::NotDetected));
        assert!(text.contains("Aucune détection"));
        assert!(text.contains("ne garantit pas"));
        assert!(!text.to_lowercase().contains("sain"));
    }
}
