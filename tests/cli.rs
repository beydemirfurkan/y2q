//! Runs the y2q binary: exit codes and output formats. Nothing here leaves
//! the machine.

use std::net::TcpListener;
use std::process::{Command, Output};

const SAMPLE: &str = "tests/fixtures/sample";

fn y2q(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_y2q")).args(args).output().expect("y2q runs")
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("y2q exits normally")
}

/// A loopback port with nothing listening on it.
fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[test]
fn no_targets_is_an_error() {
    assert_eq!(code(&y2q(&[])), 2);
}

#[test]
fn findings_cross_the_fail_on_limit() {
    assert_eq!(code(&y2q(&[SAMPLE])), 0);
    assert_eq!(code(&y2q(&["--fail-on", "now", SAMPLE])), 1);
}

#[test]
fn a_target_that_cannot_be_scanned_fails_the_run() {
    // Before, the files alone decided: an unreachable endpoint passed a gate.
    let unreachable = format!("127.0.0.1:{}", closed_port());
    let output = y2q(&["--timeout", "2", "--fail-under", "80", SAMPLE, &unreachable]);
    assert_eq!(code(&output), 2);
    assert!(String::from_utf8_lossy(&output.stderr).contains("1 target could not be scanned"));
}

#[test]
fn json_report_parses_and_counts() {
    let output = y2q(&["--json", SAMPLE]);
    assert_eq!(code(&output), 0);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["summary"]["inventory"]["act_now"], 10);
    assert!(report["summary"].get("failed").is_none());
}

#[test]
fn the_same_target_twice_is_scanned_once() {
    let output = y2q(&["--json", SAMPLE, SAMPLE]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["targets"].as_array().unwrap().len(), 1);
}
