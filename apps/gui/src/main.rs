//! Interface Tauri (ADR-034). La page ne fait que lire l'état ; aucun accès générique au système.
mod view;

use std::sync::Mutex;

use antivirus_desktop::state::AppState;
use tauri::State;
use view::StateView;

struct Shared(Mutex<AppState>);

/// Seule commande exposée à la page : lecture de l'état, déjà assaini.
#[tauri::command]
fn get_state(shared: State<'_, Shared>) -> Result<String, String> {
    let state = shared
        .0
        .lock()
        .map_err(|_| "état indisponible".to_string())?;
    Ok(StateView::from_state(&state).to_json())
}

fn main() {
    tauri::Builder::default()
        .manage(Shared(Mutex::new(AppState::new())))
        .invoke_handler(tauri::generate_handler![get_state])
        .run(tauri::generate_context!())
        .expect("erreur au lancement de l'interface");
}
