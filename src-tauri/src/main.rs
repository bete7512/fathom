// Prevents an extra console window on Windows; harmless on Linux.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::args().any(|a| a == "--scan-headless") {
        std::process::exit(fathom_lib::headless_scan());
    }
    fathom_lib::run();
}
