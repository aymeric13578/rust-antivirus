#![no_main]
use antivirus_detection::ElfParser;
use libfuzzer_sys::fuzz_target;

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    common::check(&ElfParser, data, 4096);
});
