// spawn `viper-cli get <ref>` and write the secret byte-exact to stdout.
// Usage: rustc -O get.rs -o viper-get && ./viper-get <bookmark-id>/<record-name>
use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let ref_ = match std::env::args().nth(1) {
        Some(r) => r,
        None => {
            eprintln!("usage: viper-get <bookmark-id>/<record-name>");
            return ExitCode::from(2);
        }
    };
    let out = match std::process::Command::new("viper-cli")
        .args(["get", &ref_])
        .env("VIPER_CLIENT_NAME", "example-rust")
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!("cannot spawn viper-cli: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !out.status.success() {
        std::io::stderr().write_all(&out.stderr).ok();
        return ExitCode::from(out.status.code().unwrap_or(1) as u8);
    }
    // secret verbatim, byte-exact (ADR-0004: no cli-added newline)
    std::io::stdout().write_all(&out.stdout).unwrap();
    ExitCode::SUCCESS
}
