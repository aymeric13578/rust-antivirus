//! Moteur de détection : formats, stratégies (signatures ; plus tard YARA, heuristiques).
mod engine;
mod magic_bytes;
mod signature_strategy;

pub use engine::DetectionEngine;
pub use magic_bytes::MagicBytesDetector;
pub use signature_strategy::SignatureStrategy;
