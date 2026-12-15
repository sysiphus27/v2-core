#![forbid(unsafe_code)]

pub mod commands;

#[tokio::main]
async fn main() {
    if let Err(exit_err) = commands::run_cli().await {
        eprintln!("v2ray error: {}", exit_err.error);
        std::process::exit(exit_err.exit_code);
    }
}
