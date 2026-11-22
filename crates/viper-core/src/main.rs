//! viper-core daemon: sole trust anchor (GLOSSARY: core).

fn main() {
    if let Err(e) = viper_core::daemon::run() {
        eprintln!("viper-core: {e}");
        std::process::exit(1);
    }
}
