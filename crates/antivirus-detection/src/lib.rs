//! Moteur de détection : formats, parseurs, heuristiques, stratégies (signatures ; plus tard YARA).
mod engine;
mod executable_formats;
mod heuristics;
mod magic_bytes;
mod signature_strategy;

pub use engine::DetectionEngine;
pub use executable_formats::{ElfParser, MachOParser, ParserRegistry, PeParser};
pub use heuristics::{
    ExecutableHeuristicStrategy, Finding, HeuristicRule, HighEntropyExecutableSection,
    WritableExecutableSection, shannon_entropy,
};
pub use magic_bytes::MagicBytesDetector;
pub use signature_strategy::SignatureStrategy;
