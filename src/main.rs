#![forbid(unsafe_code)]

#[tokio::main]
async fn main() -> std::process::ExitCode {
    bugraiser::run().await
}
