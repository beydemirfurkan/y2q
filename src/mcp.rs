//! `y2q mcp`: the scanner as a Model Context Protocol server on standard
//! input and output, for AI agents that cannot run a command themselves.
//!
//! Two protocol eras are served side by side. Since revision 2026-07-28 every
//! request stands alone and carries its protocol version; earlier revisions
//! open with an `initialize` handshake. Messages are JSON-RPC 2.0, one a line.

use std::io::{BufRead, Write};
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::model::Report;
use crate::scan;
use crate::target::Target;

/// The revision without a handshake, and the handshake revisions before it.
const MODERN: &str = "2026-07-28";
const LEGACY: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_VERSION: i64 = -32022;

/// How long a client may keep the tool list before asking again.
const LIST_TTL_MS: u64 = 3_600_000;
const MAX_TARGETS: usize = 50;
const DEFAULT_LIMIT: u64 = 100;
const TIMEOUT: Duration = Duration::from_secs(5);
const JOBS: usize = 16;

const INSTRUCTIONS: &str = "y2q reports where RSA, Diffie-Hellman and elliptic-curve cryptography are still in use \
and what to migrate first. Call `scan` with hosts or absolute paths. Findings marked `now` are key exchange, \
encryption or settings that expose traffic recorded today; `plan` are signatures, certificates and keys to migrate \
by 2035. Neither means the algorithm is broken today. Each finding carries the evidence and, where known, the fix.";

struct Failure {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl Failure {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Failure { code, message: message.into(), data: None }
    }
}

/// Answers requests until the input closes.
pub fn serve(input: impl BufRead, mut output: impl Write) -> std::io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = handle(&line) {
            writeln!(output, "{reply}")?;
            output.flush()?;
        }
    }
    Ok(())
}

/// The reply to one message, or nothing for a notification.
fn handle(line: &str) -> Option<Value> {
    let Ok(message) = serde_json::from_str::<Value>(line) else {
        return Some(error(Value::Null, Failure::new(PARSE_ERROR, "Message is not JSON")));
    };
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return Some(error(Value::Null, Failure::new(INVALID_REQUEST, "Message is not a JSON-RPC request")));
    };
    // A message without an id is a notification: nothing to answer.
    let id = message.get("id")?.clone();
    let params = message.get("params").cloned().unwrap_or_else(|| json!({}));

    let requested = params.pointer(&format!("/_meta/{}", VERSION_KEY.replace('/', "~1"))).and_then(Value::as_str);
    if let Some(version) = requested
        && version != MODERN
        && !LEGACY.contains(&version)
    {
        let mut failure = Failure::new(UNSUPPORTED_VERSION, "Unsupported protocol version");
        failure.data = Some(json!({ "supported": supported_versions(), "requested": version }));
        return Some(error(id, failure));
    }
    // Only the revision without a handshake knows these fields.
    let modern = requested == Some(MODERN) || method == "server/discover";

    let outcome = match method {
        "initialize" => Ok(initialize(&params)),
        "ping" => Ok(json!({})),
        "server/discover" => Ok(json!({
            "supportedVersions": supported_versions(),
            "capabilities": { "tools": {} },
            "instructions": INSTRUCTIONS,
            "ttlMs": LIST_TTL_MS,
            "cacheScope": "public",
        })),
        "tools/list" => {
            let mut result = json!({ "tools": [tool()] });
            if modern {
                result["ttlMs"] = json!(LIST_TTL_MS);
                result["cacheScope"] = json!("public");
            }
            Ok(result)
        }
        "tools/call" => call(&params),
        other => Err(Failure::new(METHOD_NOT_FOUND, format!("Method not found: {other}"))),
    };

    Some(match outcome {
        Ok(mut result) => {
            if modern && let Some(fields) = result.as_object_mut() {
                fields.insert("resultType".into(), json!("complete"));
                fields.insert("_meta".into(), json!({ SERVER_INFO_KEY: server_info() }));
            }
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        Err(failure) => error(id, failure),
    })
}

fn error(id: Value, failure: Failure) -> Value {
    let mut body = Map::new();
    body.insert("code".into(), json!(failure.code));
    body.insert("message".into(), json!(failure.message));
    if let Some(data) = failure.data {
        body.insert("data".into(), data);
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": body })
}

fn supported_versions() -> Vec<&'static str> {
    std::iter::once(MODERN).chain(LEGACY).collect()
}

fn server_info() -> Value {
    json!({ "name": "y2q", "title": "y2q", "version": env!("CARGO_PKG_VERSION") })
}

/// The handshake of the earlier revisions: agree on the client's version if
/// it is one of them, otherwise offer the newest.
fn initialize(params: &Value) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
    let version = LEGACY.iter().find(|v| **v == asked).unwrap_or(&LEGACY[0]);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": server_info(),
        "instructions": INSTRUCTIONS,
    })
}

fn tool() -> Value {
    json!({
        "name": "scan",
        "title": "Post-quantum readiness scan",
        "description": "Find where RSA, Diffie-Hellman and elliptic-curve cryptography are in use and what to \
    migrate first. For a TLS or SSH endpoint: the key exchange and certificate algorithms it negotiates and a readiness \
    score from 0 to 100. For a file or directory: private keys, certificates, server settings (OpenSSH, nginx, Apache, \
    HAProxy), cryptography API calls (Python, JavaScript/TypeScript, Go, Java/Kotlin) and dependencies, each with file, \
    line and a suggested fix. Read-only: endpoints get a handshake and no application data; files are read, never changed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "targets": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "maxItems": MAX_TARGETS,
                    "description": "What to scan. Endpoints: `example.com`, `example.com:8443`, `ssh://host`. \
    Files and directories: an absolute path such as `/home/me/project`.",
                },
                "include_tests": {
                    "type": "boolean",
                    "description": "Also list findings in tests, documentation and examples. Default false.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Most file findings to return for each target, most urgent first. Default 100.",
                },
            },
            "required": ["targets"],
        },
        "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": true },
    })
}

fn call(params: &Value) -> Result<Value, Failure> {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    if name != "scan" {
        return Err(Failure::new(INVALID_PARAMS, format!("Unknown tool: {name}")));
    }
    let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    // A scan that cannot start is the model's to correct, so it goes back as a tool result.
    let (text, failed) = match run(&arguments) {
        Ok(report) => (report.to_string(), false),
        Err(message) => (message, true),
    };
    Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": failed }))
}

fn run(arguments: &Value) -> Result<Value, String> {
    let inputs: Vec<&str> = arguments
        .get("targets")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if inputs.is_empty() {
        return Err("`targets` must be a list with at least one host or path, such as [\"example.com\"].".into());
    }
    if inputs.len() > MAX_TARGETS {
        return Err(format!("At most {MAX_TARGETS} targets in one call; this one has {}.", inputs.len()));
    }
    let targets = inputs.iter().map(|input| Target::parse(input)).collect::<Result<Vec<_>, _>>()?;
    let include_tests = arguments.get("include_tests").and_then(Value::as_bool).unwrap_or(false);
    let limit = arguments.get("limit").and_then(Value::as_u64).unwrap_or(DEFAULT_LIMIT).max(1) as usize;

    let report = Report::new(scan::scan_all(&targets, TIMEOUT, JOBS));
    let mut report = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    for target in report["targets"].as_array_mut().into_iter().flatten() {
        if let Some(files) = target.get_mut("files").and_then(Value::as_object_mut) {
            trim(files, include_tests, limit);
        }
    }
    Ok(report)
}

/// Keeps what an agent can act on: no findings that need nothing done, the
/// most urgent first, and no more than fit in a reply.
fn trim(files: &mut Map<String, Value>, include_tests: bool, limit: usize) {
    let Some(Value::Array(occurrences)) = files.get_mut("occurrences") else { return };
    occurrences.retain(|o| o["urgency"] != "ok" && (include_tests || o["in_tests"] != true));
    occurrences.sort_by_key(|o| (o["in_tests"] == true, o["urgency"] != "now"));
    let omitted = occurrences.len().saturating_sub(limit);
    occurrences.truncate(limit);
    if omitted > 0 {
        files.insert("omitted".into(), json!(omitted));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(lines: &[Value]) -> Vec<Value> {
        let input: String = lines.iter().map(|line| format!("{line}\n")).collect();
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output).unwrap();
        String::from_utf8(output).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    fn modern(id: u32, method: &str, params: Value) -> Value {
        let mut params = params;
        params["_meta"] = json!({ VERSION_KEY: MODERN });
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
    }

    #[test]
    fn answers_a_client_that_opens_with_a_handshake() {
        let replies = exchange(&[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        ]);
        assert_eq!(replies.len(), 2, "a notification gets no reply");
        assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(replies[1]["result"]["tools"][0]["name"], "scan");
        assert!(replies[1]["result"].get("resultType").is_none());
    }

    #[test]
    fn answers_a_client_without_a_handshake() {
        let replies = exchange(&[modern(1, "server/discover", json!({})), modern(2, "tools/list", json!({}))]);
        assert_eq!(replies[0]["result"]["supportedVersions"][0], MODERN);
        assert_eq!(replies[0]["result"]["resultType"], "complete");
        assert_eq!(replies[1]["result"]["cacheScope"], "public");
        assert_eq!(replies[1]["result"]["_meta"][SERVER_INFO_KEY]["name"], "y2q");
    }

    #[test]
    fn names_its_versions_when_asked_for_another() {
        let mut request = modern(1, "tools/list", json!({}));
        request["params"]["_meta"][VERSION_KEY] = json!("1900-01-01");
        let replies = exchange(&[request, json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/list" }), json!(7)]);
        assert_eq!(replies[0]["error"]["code"], UNSUPPORTED_VERSION);
        assert_eq!(replies[0]["error"]["data"]["requested"], "1900-01-01");
        assert_eq!(replies[1]["error"]["code"], METHOD_NOT_FOUND);
        assert_eq!(replies[2]["error"]["code"], INVALID_REQUEST);
    }

    #[test]
    fn scans_a_directory_and_leaves_out_tests() {
        let sample = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sample");
        let call = |arguments: Value| {
            let reply = &exchange(&[modern(1, "tools/call", json!({ "name": "scan", "arguments": arguments }))])[0];
            assert_eq!(reply["result"]["isError"], false, "{reply}");
            serde_json::from_str::<Value>(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
        };

        let report = call(json!({ "targets": [sample], "limit": 5 }));
        let files = &report["targets"][0]["files"];
        let occurrences = files["occurrences"].as_array().unwrap();
        assert_eq!(report["summary"]["inventory"]["act_now"], 10);
        assert_eq!(occurrences.len(), 5);
        assert!(occurrences.iter().all(|o| o["urgency"] == "now" && o["in_tests"] == false));
        assert_eq!(files["omitted"], 10 + 22 - 5);

        let everything = call(json!({ "targets": [sample], "include_tests": true, "limit": 1000 }));
        assert!(
            everything["targets"][0]["files"]["occurrences"].as_array().unwrap().iter().any(|o| o["in_tests"] == true)
        );
    }

    #[test]
    fn a_scan_that_cannot_start_is_a_tool_error() {
        let replies = exchange(&[
            modern(1, "tools/call", json!({ "name": "scan", "arguments": { "targets": [] } })),
            modern(2, "tools/call", json!({ "name": "scan", "arguments": { "targets": ["/no/such/dir"] } })),
            modern(3, "tools/call", json!({ "name": "delete" })),
        ]);
        assert_eq!(replies[0]["result"]["isError"], true);
        assert!(replies[1]["result"]["content"][0]["text"].as_str().unwrap().contains("no such file"));
        assert_eq!(replies[2]["error"]["code"], INVALID_PARAMS);
    }
}
