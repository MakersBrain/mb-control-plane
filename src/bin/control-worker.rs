use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let trace_context = std::sync::Arc::new(mb_control_plane::telemetry::current_trace_context);
    let trace = control_worker::runtime::WorkerTraceHooks::new(
        trace_context,
        mb_control_plane::telemetry::attach_validated_durable_trace_parent,
        control_worker::deployment_driver::traced,
    );
    match control_worker::runtime::run_process(
        trace,
        mb_control_plane::telemetry::current_trace_context,
        mb_control_plane::telemetry::init,
    )
    .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "{{\"level\":\"ERROR\",\"service\":\"{}\",\"error_class\":\"{}\",\"message\":\"worker stopped\"}}",
                control_worker::runtime::SERVICE_NAME,
                error.error_class()
            );
            ExitCode::FAILURE
        }
    }
}
