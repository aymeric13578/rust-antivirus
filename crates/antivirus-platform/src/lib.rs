//! Adaptateurs spécifiques à chaque système d'exploitation.
#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{LinuxDirectoryWalker, LinuxFileReader, LinuxRandom};
