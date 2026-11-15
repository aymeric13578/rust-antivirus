use std::time::{Duration, Instant};

use antivirus_desktop::controller::{drain, start_scan};
use antivirus_desktop::state::{AppState, Phase};

const EICAR: &str = concat!(
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
    "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
);

fn run(root: &std::path::Path) -> AppState {
    let rx = start_scan(root.to_path_buf()).unwrap();
    let mut state = AppState::new();
    state.begin(&root.display().to_string());
    let start = Instant::now();
    while state.phase == Phase::Running {
        drain(&mut state, &rx);
        assert!(start.elapsed() < Duration::from_secs(30), "délai dépassé");
        std::thread::sleep(Duration::from_millis(5));
    }
    state
}

#[test]
fn a_real_scan_reports_the_eicar_threat_through_the_controller() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ok.txt"), b"hello").unwrap();
    std::fs::write(dir.path().join("eicar.txt"), EICAR).unwrap();

    let state = run(dir.path());
    assert_eq!(state.phase, Phase::Finished);
    assert_eq!(
        (state.analyzed, state.malicious, state.suspicious),
        (2, 1, 0)
    );
    assert_eq!(state.findings.len(), 1);
    assert!(state.headline().contains("1 menace(s) détectée(s)"));
}

#[test]
fn a_clean_folder_never_claims_to_be_safe() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ok.txt"), b"hello").unwrap();

    let state = run(dir.path());
    assert_eq!(state.phase, Phase::Finished);
    assert!(state.headline().contains("ne garantit pas"));
}

#[test]
fn a_missing_folder_ends_in_the_failed_state() {
    let dir = tempfile::tempdir().unwrap();
    let state = run(&dir.path().join("absent"));
    assert!(matches!(state.phase, Phase::Failed(_)));
}
