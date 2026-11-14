mod byte_reader;
mod elf;
mod pe;
mod registry;

pub use elf::ElfParser;
pub use pe::PeParser;
pub use registry::ParserRegistry;
