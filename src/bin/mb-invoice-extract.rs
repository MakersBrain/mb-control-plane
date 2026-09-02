#[tokio::main]
async fn main() -> std::process::ExitCode {
    mb_control_plane::invoice_cli::main_entry().await
}
