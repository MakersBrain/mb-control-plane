#[tokio::main]
async fn main() -> std::process::ExitCode {
    control_invoice::cli::main_entry().await
}
