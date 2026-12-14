#![forbid(unsafe_code)]

pub mod commands;

#[tokio::main]
async fn main() {
    if let Err(err) = commands::run_cli().await {
        eprintln!("v2ray error: {err}");
        std::process::exit(23);
    }
}
