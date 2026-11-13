//! Moteur de détection : formats, parseurs, stratégies (signatures ; plus tard YARA, heuristiques).
mod engine;
mod executable_formats;
mod magic_bytes;
mod signature_strategy;

pub use engine::DetectionEngine;
pub use executable_formats::ElfParser;
pub use magic_bytes::MagicBytesDetector;
pub use signature_strategy::SignatureStrategy;
