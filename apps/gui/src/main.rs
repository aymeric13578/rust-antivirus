//! Interface Tauri (ADR-034, ADR-035, ADR-037). Commandes exposées : get_state et start_scan seulement.
mod session;
mod view;

use std::sync::Mutex;

use session::Session;
use tauri::State;
use view::{StateView, json_string};

struct Shared(Mutex<Session>);

/// Ajoute le champ `sources` au JSON de la vue.
fn json_with_sources(view: &StateView, sources: &str) -> String {
    let json = view.to_json();
    let body = json.strip_suffix('}').unwrap_or(&json);
    format!("{body},\"sources\":{}}}", json_string(sources))
}

/// Applique les messages du scan en cours, puis rend l'état (texte assaini).
#[tauri::command]
fn get_state(shared: State<'_, Shared>) -> Result<String, String> {
    let mut session = shared
        .0
        .lock()
        .map_err(|_| "état indisponible".to_string())?;
    let sources = session.sources_label();
    let view = StateView::from_state(session.poll());
    Ok(json_with_sources(&view, &sources))
}

#[tauri::command]
fn start_scan(
    shared: State<'_, Shared>,
    path: String,
    db: Option<String>,
    trust: Option<String>,
    rules: Option<String>,
) -> Result<(), String> {
    let mut session = shared
        .0
        .lock()
        .map_err(|_| "état indisponible".to_string())?;
    session.start_with(
        &path,
        &db.unwrap_or_default(),
        &trust.unwrap_or_default(),
        &rules.unwrap_or_default(),
    )
}

fn main() {
    tauri::Builder::default()
        .manage(Shared(Mutex::new(Session::default())))
        .invoke_handler(tauri::generate_handler![get_state, start_scan])
        .run(tauri::generate_context!())
        .expect("erreur au lancement de l'interface");
}

#[cfg(test)]
mod tests {
    use antivirus_desktop::state::AppState;

    use super::*;

    #[test]
    fn the_sources_are_appended_and_escaped() {
        let view = StateView::from_state(&AppState::new());
        let json = json_with_sources(&view, "a\"<b>");
        assert!(json.starts_with("{\"running\":false"));
        assert!(json.ends_with(",\"sources\":\"a\\\"\\u003cb\\u003e\"}"));
        assert_eq!(json.matches("\"sources\"").count(), 1);
    }
}
