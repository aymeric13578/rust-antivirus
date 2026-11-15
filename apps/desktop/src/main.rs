//! Point d'entrée de l'application de bureau. La fenêtre GPUI viendra au maillon B (ADR-033) ;
//! pour l'instant, un scan sans fenêtre exerce le contrôleur : `antivirus-desktop <dossier>`.
use std::process::ExitCode;
use std::time::Duration;

use antivirus_desktop::controller::{drain, start_scan};
use antivirus_desktop::state::{AppState, Phase};

fn main() -> ExitCode {
    println!(
        "Antivirus : application de bureau ({} {})",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let Some(root) = std::env::args_os().nth(1) else {
        println!("{}", AppState::new().headline());
        println!("usage : antivirus-desktop <dossier>   (scan sans fenêtre, en attendant GPUI)");
        return ExitCode::SUCCESS;
    };

    let mut state = AppState::new();
    state.begin(&root.to_string_lossy());
    let rx = match start_scan(root.into()) {
        Ok(rx) => rx,
        Err(e) => {
            eprintln!("impossible de démarrer le scan : {e}");
            return ExitCode::from(2);
        }
    };
    while state.phase == Phase::Running {
        drain(&mut state, &rx);
        std::thread::sleep(Duration::from_millis(50));
    }
    println!("{}", state.headline());
    if let Some(line) = state.coverage_line() {
        println!("Couverture : {line}");
    }
    for finding in &state.findings {
        println!(
            "  {:?} : {} -> {} (score {})",
            finding.severity, finding.path, finding.name, finding.score
        );
    }
    match state.phase {
        Phase::Finished => ExitCode::SUCCESS,
        _ => ExitCode::from(2),
    }
}
