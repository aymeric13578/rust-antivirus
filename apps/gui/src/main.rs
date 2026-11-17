//! Interface Tauri (ADR-034, ADR-035). Commandes exposées : get_state et start_scan seulement.
mod session;
mod view;

use std::sync::Mutex;

use session::Session;
use tauri::State;
use view::StateView;

struct Shared(Mutex<Session>);

/// Applique les messages du scan en cours, puis rend l'état (texte assaini).
#[tauri::command]
fn get_state(shared: State<'_, Shared>) -> Result<String, String> {
    let mut session = shared
        .0
        .lock()
        .map_err(|_| "état indisponible".to_string())?;
    Ok(StateView::from_state(session.poll()).to_json())
}

#[tauri::command]
fn start_scan(shared: State<'_, Shared>, path: String) -> Result<(), String> {
    let mut session = shared
        .0
        .lock()
        .map_err(|_| "état indisponible".to_string())?;
    session.start(&path)
}

fn main() {
    tauri::Builder::default()
        .manage(Shared(Mutex::new(Session::default())))
        .invoke_handler(tauri::generate_handler![get_state, start_scan])
        .run(tauri::generate_context!())
        .expect("erreur au lancement de l'interface");
}
