//! One-shot minion entrypoint.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(name = "proxyd-minion", version, about = "One-shot worker for proxyd")]
struct Args {
    /// Task file path.
    #[arg(long, default_value = "/run/secrets/minion/task.json")]
    task_file: PathBuf,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let result = proxyd_minion::run_from_file(&args.task_file).await;
    let Ok(line) = serde_json::to_string(&result) else {
        return ExitCode::FAILURE;
    };
    let mut stdout = std::io::stdout().lock();
    if writeln!(stdout, "{line}").is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
