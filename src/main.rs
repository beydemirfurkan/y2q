use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

use y2q::baseline::Baseline;
use y2q::model::Report;
use y2q::target::Target;
use y2q::{cbom, mcp, report, sarif, scan};

/// Post-quantum readiness inventory for endpoints, files and source code.
///
/// Reports which key exchange and signature algorithms are in use, which of
/// them a quantum computer would break, and what to change first.
#[derive(Parser)]
#[command(name = "y2q", version, max_term_width = 90, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// What to scan: example.com, example.com:8443, ssh://host, smtp://mx.example.com, or a path such as .
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,

    /// Read more targets from a file, one per line (# starts a comment)
    #[arg(short = 'f', long, value_name = "FILE")]
    targets_file: Option<PathBuf>,

    /// Print the report as JSON, or write it to a file with --json=FILE
    #[arg(long, value_name = "FILE", num_args = 0..=1, require_equals = true, default_missing_value = "-")]
    json: Option<String>,

    /// Print SARIF 2.1.0 for code scanning, or write it with --sarif=FILE
    #[arg(long, value_name = "FILE", num_args = 0..=1, require_equals = true, default_missing_value = "-")]
    sarif: Option<String>,

    /// Print a CycloneDX 1.6 cryptographic bill of materials, or write it with --cbom=FILE
    #[arg(long, value_name = "FILE", num_args = 0..=1, require_equals = true, default_missing_value = "-")]
    cbom: Option<String>,

    /// Show every finding, including those that need no action
    #[arg(short, long)]
    verbose: bool,

    /// Exit with status 1 if any endpoint scores below this value
    #[arg(long, value_name = "SCORE", value_parser = clap::value_parser!(u8).range(0..=100))]
    fail_under: Option<u8>,

    /// Exit with status 1 if files contain findings this urgent: "now", or "plan" for both
    #[arg(long, value_name = "URGENCY", value_parser = ["now", "plan"])]
    fail_on: Option<String>,

    /// Leave out file findings recorded in this baseline, so only new ones count
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// Record the current file findings as the baseline and report nothing as new
    #[arg(long, value_name = "FILE")]
    write_baseline: Option<PathBuf>,

    /// TLS server name to send instead of the host, to scan a name at an address: --sni example.com 192.0.2.1
    #[arg(long, value_name = "NAME")]
    sni: Option<String>,

    /// Seconds to wait for each connection
    #[arg(long, value_name = "SECONDS", default_value_t = 5)]
    timeout: u64,

    /// Endpoints to scan at the same time
    #[arg(long, value_name = "N", default_value_t = 16)]
    jobs: usize,
}

#[derive(Subcommand)]
enum Command {
    /// Serve scans to AI agents over the Model Context Protocol, on standard input and output
    Mcp,
}

/// Exit status when a limit given with --fail-on or --fail-under is crossed.
const EXIT_LIMIT: u8 = 1;
/// Exit status when a target could not be scanned or the input was wrong.
const EXIT_ERROR: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(Command::Mcp) = cli.command {
        return match mcp::serve(std::io::stdin().lock(), std::io::stdout().lock()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&format!("cannot serve: {e}")),
        };
    }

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

    let mut targets: Vec<Target> = Vec::with_capacity(inputs.len());
    for input in &inputs {
        match Target::parse(input) {
            // The same target twice would be scanned and reported twice.
            Ok(target) if targets.contains(&target) => {}
            Ok(target) => targets.push(target),
            Err(e) => return fail(&e),
        }
    }
    if let Some(name) = &cli.sni {
        for target in &mut targets {
            if let Target::Endpoint(endpoint) = target {
                endpoint.server_name = Some(name.clone());
            }
        }
    }

    // Each format goes to standard output or to a file. With files only, the
    // text report is still printed, which is what a CI log wants.
    type Render = fn(&Report) -> String;
    let formats: [(&Option<String>, Render); 3] =
        [(&cli.json, report::json), (&cli.sarif, sarif::sarif), (&cli.cbom, cbom::cbom)];
    if formats.iter().filter(|(to, _)| to.as_deref() == Some("-")).count() > 1 {
        return fail(
            "only one of --json, --sarif and --cbom can be printed; give the others a file, as in --sarif=FILE",
        );
    }

    let mut scanned = scan::scan_all(&targets, Duration::from_secs(cli.timeout.max(1)), cli.jobs);
    if let Some(path) = &cli.write_baseline {
        let baseline = Baseline::from_targets(&scanned);
        if let Err(e) = std::fs::write(path, baseline.to_json()) {
            return fail(&format!("cannot write {}: {e}", path.display()));
        }
        eprintln!("y2q: recorded {} findings in {}", baseline.size(), path.display());
        baseline.apply(&mut scanned);
    }
    if let Some(path) = &cli.baseline {
        match Baseline::load(path) {
            Ok(baseline) => baseline.apply(&mut scanned),
            Err(e) => return fail(&e),
        }
    }
    let report = Report::new(scanned);

    let mut printed = false;
    for (to, render) in formats {
        match to.as_deref() {
            Some("-") => {
                println!("{}", render(&report));
                printed = true;
            }
            Some(path) => {
                if let Err(e) = std::fs::write(path, render(&report) + "\n") {
                    return fail(&format!("cannot write {path}: {e}"));
                }
            }
            None => {}
        }
    }
    if !printed {
        anstream::print!("{}", report::text(&report, cli.verbose));
    }

    exit_code(&report, cli.fail_under, cli.fail_on.as_deref())
}

/// A target that could not be scanned fails the run: a gate cannot pass what
/// it did not see. Otherwise the limits decide.
fn exit_code(report: &Report, fail_under: Option<u8>, fail_on: Option<&str>) -> ExitCode {
    if report.summary.failed > 0 {
        let failed = report.summary.failed;
        anstream::eprintln!("y2q: {failed} target{} could not be scanned", if failed == 1 { "" } else { "s" });
        return ExitCode::from(EXIT_ERROR);
    }
    let below = |limit: u8| report.targets.iter().filter_map(|t| t.score).any(|s| s.total < limit);
    let inventory = report.summary.inventory.as_ref();
    let found = match fail_on {
        Some("now") => inventory.is_some_and(|i| i.act_now > 0),
        Some(_) => inventory.is_some_and(|i| i.act_now + i.plan > 0),
        None => false,
    };
    if fail_under.is_some_and(below) || found { ExitCode::from(EXIT_LIMIT) } else { ExitCode::SUCCESS }
}

fn fail(message: &str) -> ExitCode {
    anstream::eprintln!("y2q: {message}");
    ExitCode::from(EXIT_ERROR)
}
