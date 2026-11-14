#![no_main]
use antivirus_detection::MachOParser;
use libfuzzer_sys::fuzz_target;

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    common::check(&MachOParser, data, 4096);
});
