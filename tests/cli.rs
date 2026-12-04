//! Runs the y2q binary: exit codes, output formats, and the TLS fallback
//! against a scripted server on the loopback interface. Nothing here leaves
//! the machine.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::thread;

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

/// One TLS record holding ServerHello (TLS 1.0, TLS_RSA_WITH_AES_128_CBC_SHA),
/// Certificate and ServerHelloDone, as an old server sends them.
fn tls10_flight(certificate: &[u8]) -> Vec<u8> {
    let message = |kind: u8, body: &[u8]| {
        let mut out = vec![kind, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
        out.extend_from_slice(body);
        out
    };
    let mut hello = vec![0x03, 0x01];
    hello.extend_from_slice(&[0x5A; 32]);
    hello.push(0);
    hello.extend_from_slice(&[0x00, 0x2F, 0]);
    let mut list = vec![0, (certificate.len() >> 8) as u8, certificate.len() as u8];
    list.extend_from_slice(certificate);
    let mut chain = vec![0, (list.len() >> 8) as u8, list.len() as u8];
    chain.extend_from_slice(&list);

    let mut handshake = message(2, &hello);
    handshake.extend(message(11, &chain));
    handshake.extend(message(14, &[]));
    let mut record = vec![22, 0x03, 0x01, (handshake.len() >> 8) as u8, handshake.len() as u8];
    record.extend(handshake);
    record
}

/// Answers every ClientHello with the same TLS 1.0 flight, then hangs up.
fn tls10_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let flight = tls10_flight(include_bytes!("fixtures/sample/keys/cert-rsa.der"));
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let flight = flight.clone();
            thread::spawn(move || answer(stream, &flight));
        }
    });
    port
}

fn answer(mut stream: TcpStream, flight: &[u8]) {
    let mut header = [0u8; 5];
    if stream.read_exact(&mut header).is_err() {
        return;
    }
    let mut hello = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
    if stream.read_exact(&mut hello).is_ok() {
        let _ = stream.write_all(flight);
    }
}

#[test]
fn a_tls10_server_gets_a_report_not_an_error() {
    let port = tls10_server();
    let output = y2q(&["--json", "--timeout", "3", &format!("127.0.0.1:{port}")]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let target = &report["targets"][0];
    assert!(target.get("error").is_none(), "{target}");
    assert_eq!(target["tls"]["version"], "TLS 1.0");
    assert_eq!(target["tls"]["cipher_suite"], "TLS_RSA_WITH_AES_128_CBC_SHA");
    assert_eq!(target["tls"]["selected_group"]["name"], "RSA key transport");
    assert_eq!(target["tls"]["certificates"][0]["key"]["name"], "RSA-2048");
    assert_eq!(target["findings"][0]["id"], "tls.protocol.no-tls13");
    assert_eq!(target["score"]["total"], 10);
    assert_eq!(code(&output), 0);
}
