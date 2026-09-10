use std::process::ExitCode;

fn startup_failure(service: &'static str, error_class: &'static str) -> ExitCode {
    eprintln!(
        "{{\"level\":\"ERROR\",\"service\":\"{service}\",\"error_class\":\"{error_class}\",\"message\":\"process startup failed\"}}"
    );
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    let trace_context = std::sync::Arc::new(mb_control_plane::telemetry::current_trace_context);
    let trace = control_worker::runtime::WorkerTraceHooks::new(
        trace_context,
        mb_control_plane::telemetry::attach_validated_durable_trace_parent,
        control_worker::deployment_driver::traced,
    );
    match control_worker::runtime::run_process(
        std::env::args().nth(1),
        trace,
        mb_control_plane::telemetry::init,
    )
    .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => startup_failure(error.service_name(), error.error_class()),
    }
}
