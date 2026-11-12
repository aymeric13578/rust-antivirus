//! Adaptateurs spécifiques à chaque système d'exploitation (voir ADR-017).
//! `current_platform` est le SEUL endroit qui choisit la plateforme.
use antivirus_application::ports::PlatformFactory;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub fn current_platform() -> Box<dyn PlatformFactory> {
    Box::new(linux::LinuxPlatform)
}

#[cfg(not(target_os = "linux"))]
compile_error!(
    "plateforme non supportée : ajoutez un module de plateforme et une branche cfg dans current_platform (ADR-017)"
);
