#[tokio::main]
async fn main() -> std::process::ExitCode {
    control_worker::capture::cli::main_entry().await
}
