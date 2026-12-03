use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;

use y2q::model::Report;
use y2q::target::Target;
use y2q::{report, scan};

/// Post-quantum readiness inventory for endpoints, files and source code.
///
/// Reports which key exchange and signature algorithms are in use, which of
/// them a quantum computer would break, and what to change first.
#[derive(Parser)]
#[command(name = "y2q", version, max_term_width = 90)]
struct Cli {
    /// What to scan: example.com, example.com:8443, ssh://host, or a path such as .
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,

    /// Read more targets from a file, one per line (# starts a comment)
    #[arg(short = 'f', long, value_name = "FILE")]
    targets_file: Option<PathBuf>,

    /// Print the report as JSON
    #[arg(long)]
    json: bool,

    /// Show every finding, including those that need no action
    #[arg(short, long)]
    verbose: bool,

    /// Exit with status 1 if any endpoint scores below this value
    #[arg(long, value_name = "SCORE", value_parser = clap::value_parser!(u8).range(0..=100))]
    fail_under: Option<u8>,

    /// Exit with status 1 if files contain findings this urgent: "now", or "plan" for both
    #[arg(long, value_name = "URGENCY", value_parser = ["now", "plan"])]
    fail_on: Option<String>,

    /// Seconds to wait for each connection
    #[arg(long, value_name = "SECONDS", default_value_t = 5)]
    timeout: u64,

    /// Endpoints to scan at the same time
    #[arg(long, value_name = "N", default_value_t = 16)]
    jobs: usize,
}

/// Exit status when nothing could be scanned or the input was wrong.
const EXIT_ERROR: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();

    let mut inputs = cli.targets.clone();
    if let Some(path) = &cli.targets_file {
        match std::fs::read_to_string(path) {
            Ok(content) => inputs.extend(
                content
                    .lines()
                    .map(|l| l.split('#').next().unwrap_or("").trim())
                    .filter(|l| !l.is_empty())
                    .map(str::to_string),
            ),
            Err(e) => return fail(&format!("cannot read {}: {e}", path.display())),
        }
    }
    if inputs.is_empty() {
        return fail("no targets given; try `y2q example.com` or `y2q ssh://example.com`");
    }

    let mut targets = Vec::with_capacity(inputs.len());
    for input in &inputs {
        match Target::parse(input) {
            Ok(target) => targets.push(target),
            Err(e) => return fail(&e),
        }
    }

    let report = Report::new(scan::scan_all(&targets, Duration::from_secs(cli.timeout.max(1)), cli.jobs));
    if cli.json {
        println!("{}", report::json(&report));
    } else {
        anstream::print!("{}", report::text(&report, cli.verbose));
    }

    if report.summary.scanned == 0 {
        return ExitCode::from(EXIT_ERROR);
    }
    let below = |limit: u8| report.targets.iter().filter_map(|t| t.score).any(|s| s.total < limit);
    let inventory = report.summary.inventory.as_ref();
    let found = match cli.fail_on.as_deref() {
        Some("now") => inventory.is_some_and(|i| i.act_now > 0),
        Some(_) => inventory.is_some_and(|i| i.act_now + i.plan > 0),
        None => false,
    };
    if cli.fail_under.is_some_and(below) || found { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

fn fail(message: &str) -> ExitCode {
    anstream::eprintln!("y2q: {message}");
    ExitCode::from(EXIT_ERROR)
}
