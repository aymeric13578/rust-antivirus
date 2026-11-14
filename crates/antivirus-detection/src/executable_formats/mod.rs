mod byte_reader;
mod elf;
mod mach_o;
mod pe;
mod registry;

pub use elf::ElfParser;
pub(crate) use mach_o::MAX_FAT_ARCHES;
pub use mach_o::MachOParser;
pub use pe::PeParser;
pub use registry::ParserRegistry;
