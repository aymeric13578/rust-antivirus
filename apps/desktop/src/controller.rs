use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::thread;

use antivirus_core::application::commands::ScanDirectoryCommand;
use antivirus_core::application::domain::scanning::ScanEvent;
use antivirus_core::application::ports::EventPublisher;
use antivirus_core::application::use_cases::ScanReport;
use antivirus_core::{default_scanner, new_scan_id};

use crate::state::{AppState, UiEvent};

/// Capacité du canal : si l'affichage est lent, le scan ralentit (contre-pression) (ADR-033).
pub const CHANNEL_CAPACITY: usize = 1024;

/// Envoie les événements du moteur au fil d'affichage.
#[derive(Clone)]
pub struct ChannelPublisher {
    tx: SyncSender<UiEvent>,
}

impl EventPublisher for ChannelPublisher {
    fn publish(&self, event: ScanEvent) {
        // Récepteur fermé (fenêtre fermée) : on ignore, le scan se termine seul.
        let _ = self.tx.send(UiEvent::Scan(event));
    }
}

/// Exécute `run` dans un fil de travail et rend le canal de ses événements.
/// Le dernier message est toujours `UiEvent::Finished`, sauf si le fil de travail panique
/// (le canal se ferme alors sans message final : voir `AppState::interrupted`).
pub fn spawn_scan<F>(run: F) -> io::Result<Receiver<UiEvent>>
where
    F: FnOnce(ChannelPublisher) -> Result<ScanReport, String> + Send + 'static,
{
    let (tx, rx) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let publisher = ChannelPublisher { tx: tx.clone() };
    thread::Builder::new()
        .name("scan".to_string())
        .spawn(move || {
            let result = run(publisher);
            let _ = tx.send(UiEvent::Finished(result));
        })?;
    Ok(rx)
}

/// Scan réel d'un dossier avec le moteur par défaut.
pub fn start_scan(root: PathBuf) -> io::Result<Receiver<UiEvent>> {
    spawn_scan(move |publisher| {
        default_scanner(publisher)
            .execute(ScanDirectoryCommand {
                scan_id: new_scan_id(),
                root,
            })
            .map_err(|e| e.to_string())
    })
}

/// Applique à l'état tous les messages disponibles, sans bloquer (appelé par le fil d'affichage).
pub fn drain(state: &mut AppState, rx: &Receiver<UiEvent>) {
    loop {
        match rx.try_recv() {
            Ok(event) => state.apply(event),
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => {
                state.interrupted();
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use antivirus_core::application::domain::detection::DetectionVerdict;
    use antivirus_core::application::domain::file::FilePath;
    use antivirus_core::application::domain::scanning::ScanId;
    use antivirus_core::application::use_cases::ScanCoverage;

    use super::*;
    use crate::state::Phase;
    use crate::test_support::report;

    fn wait_until_done(state: &mut AppState, rx: &Receiver<UiEvent>) {
        let start = Instant::now();
        while state.phase == Phase::Running {
            drain(state, rx);
            assert!(start.elapsed() < Duration::from_secs(10), "délai dépassé");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn file_analyzed() -> ScanEvent {
        ScanEvent::FileAnalyzed {
            scan_id: ScanId::from_u128(1),
            path: FilePath::new("/a").unwrap(),
            verdict: DetectionVerdict::NotDetected,
        }
    }

    #[test]
    fn events_flow_to_the_state_and_the_final_report_ends_the_scan() {
        let rx = spawn_scan(|publisher| {
            for _ in 0..5 {
                publisher.publish(file_analyzed());
            }
            Ok(report(5, 0, ScanCoverage::default()))
        })
        .unwrap();
        let mut state = AppState::new();
        state.begin("/root");
        wait_until_done(&mut state, &rx);
        assert_eq!(state.phase, Phase::Finished);
        assert_eq!(state.analyzed, 5);
    }

    #[test]
    fn a_failing_scan_ends_in_the_failed_state() {
        let rx = spawn_scan(|_| Err("racine invalide".to_string())).unwrap();
        let mut state = AppState::new();
        state.begin("/root");
        wait_until_done(&mut state, &rx);
        assert_eq!(state.phase, Phase::Failed("racine invalide".into()));
    }

    #[test]
    fn a_panicking_worker_is_reported_as_failed_never_as_finished() {
        let rx = spawn_scan(|_| -> Result<ScanReport, String> { panic!("panne simulée") }).unwrap();
        let mut state = AppState::new();
        state.begin("/root");
        wait_until_done(&mut state, &rx);
        assert!(matches!(state.phase, Phase::Failed(_)));
    }

    #[test]
    fn more_events_than_the_channel_capacity_are_not_lost() {
        let count = CHANNEL_CAPACITY * 3;
        let rx = spawn_scan(move |publisher| {
            for _ in 0..count {
                publisher.publish(file_analyzed());
            }
            Ok(report(count as u64, 0, ScanCoverage::default()))
        })
        .unwrap();
        let mut state = AppState::new();
        state.begin("/root");
        let mut seen = 0u64;
        let start = Instant::now();
        while state.phase == Phase::Running {
            drain(&mut state, &rx);
            seen = seen.max(state.analyzed);
            assert!(start.elapsed() < Duration::from_secs(10), "délai dépassé");
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(state.phase, Phase::Finished);
        assert_eq!(state.analyzed, count as u64);
        assert!(seen > 0);
    }

    #[test]
    fn closing_the_receiver_does_not_make_the_worker_panic() {
        let (done_tx, done_rx) = mpsc::channel();
        let rx = spawn_scan(move |publisher| {
            for _ in 0..CHANNEL_CAPACITY * 2 {
                publisher.publish(file_analyzed());
            }
            let _ = done_tx.send(());
            Ok(report(0, 0, ScanCoverage::default()))
        })
        .unwrap();
        drop(rx);
        assert!(done_rx.recv_timeout(Duration::from_secs(10)).is_ok());
    }
}
