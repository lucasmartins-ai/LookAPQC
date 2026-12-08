use std::fs;
use std::io::{BufReader, Cursor, Write};
use std::process::{Command, Stdio};

use lookapqc_mcp::{McpServer, McpServerPolicy};
use lookapqc_verify::ProbePolicy;
use serde_json::{Value, json};
use tempfile::TempDir;

fn send_lines(server: &McpServer, reqs: &[Value]) -> Vec<Value> {
    let mut input = String::new();
    for r in reqs {
        input.push_str(&serde_json::to_string(r).unwrap());
        input.push('\n');
    }
    let mut output = Vec::new();
    server
        .serve(BufReader::new(Cursor::new(input.as_bytes())), &mut output)
        .unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect()
}

#[test]
fn mcp_protocol_full_session_all_5_tools_and_security_guards() {
    let ws = TempDir::new().unwrap();
    fs::write(ws.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
    fs::write(
        ws.path().join("nginx.conf"),
        "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("schema.prisma"),
        "model Session {\n  id String @id\n  accessToken String @db.VarChar(512)\n}\n",
    )
    .unwrap();

    // Create symlink pointing outside workspace to assert refusal.
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret.txt"), "top-secret").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path(), ws.path().join("escape_link")).unwrap();

    // 1. Read-only MCP server (allow_apply = false, allow_network_probe = false).
    let ro_policy = McpServerPolicy::new(
        ws.path(),
        false,
        ProbePolicy {
            allow_loopback_probe: true, // Policy constructor MUST force this to false!
            ..ProbePolicy::default()
        },
    )
    .unwrap();
    assert!(!ro_policy.probe_policy.allow_loopback_probe);

    let ro_server = McpServer::new(ro_policy);
    let responses = send_lines(
        &ro_server,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "scan_cbom", "arguments": {"format": "agent-json"}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "plan_migration", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_refactor_slice", "arguments": {"all_agent_refactors": true}}}),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "apply_codemod", "arguments": {"apply": true}}}),
            json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "scan_cbom", "arguments": {"path": "../"}}}),
            json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "verify_sandbox", "arguments": {"probe_targets": ["127.0.0.1:443"]}}}),
        ],
    );

    // Notifications produce no response -> 9 responses total.
    assert_eq!(responses.len(), 9);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[2]["result"]["tools"].as_array().unwrap().len(), 5);
    assert_eq!(responses[3]["result"]["isError"], false);
    assert!(
        responses[3]["result"]["structuredContent"]["summary"]["blocked_by_pin"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert_eq!(responses[4]["result"]["isError"], false);
    assert_eq!(responses[5]["result"]["isError"], false);
    // `apply: true` refused when server lacks `--allow-apply`
    assert_eq!(responses[6]["result"]["isError"], true);
    // `../` path traversal refused
    assert_eq!(responses[7]["result"]["isError"], true);
    // SSRF / network probe refused when server lacks `--allow-network-probe`
    assert_eq!(responses[8]["result"]["isError"], true);

    #[cfg(unix)]
    {
        let sym_resp = send_lines(
            &ro_server,
            &[
                json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "scan_cbom", "arguments": {"path": "escape_link"}}}),
            ],
        );
        assert_eq!(sym_resp[0]["result"]["isError"], true);
    }

    // 2. Oversized > 4 MiB line guard emits -32600 without crashing, invalid UTF-8 emits -32700,
    //    `id: null` returns a response (not treated as notification), and JSON-RPC batches succeed.
    let huge = "x".repeat(4 * 1024 * 1024 + 64);
    let mut out = Vec::new();
    ro_server
        .serve(BufReader::new(Cursor::new(huge.as_bytes())), &mut out)
        .unwrap();
    let err_json: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(err_json["error"]["code"], -32600);

    let mut utf8_out = Vec::new();
    ro_server
        .serve(BufReader::new(Cursor::new(b"\xff\xfe\n")), &mut utf8_out)
        .unwrap();
    let utf8_err: Value = serde_json::from_slice(&utf8_out).unwrap();
    assert_eq!(utf8_err["error"]["code"], -32700);

    let extra_resps = send_lines(
        &ro_server,
        &[
            json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
            json!([
                {"jsonrpc": "2.0", "id": 100, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 101, "method": "ping"}
            ]),
        ],
    );
    assert_eq!(extra_resps[0]["id"], Value::Null);
    assert_eq!(extra_resps[0]["result"], json!({}));
    assert_eq!(extra_resps[1].as_array().unwrap().len(), 2);

    // 3. Opt-in `--allow-apply` allows apply_codemod and passes verify_sandbox afterward.
    let rw_policy = McpServerPolicy::new(ws.path(), true, ProbePolicy::default()).unwrap();
    let rw_server = McpServer::new(rw_policy);
    let rw_resps = send_lines(
        &rw_server,
        &[
            json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "apply_codemod", "arguments": {"apply": true}}}),
            json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "verify_sandbox", "arguments": {"changed_files": ["nginx.conf"]}}}),
        ],
    );
    assert_eq!(rw_resps[0]["result"]["isError"], false);
    assert_eq!(rw_resps[0]["result"]["structuredContent"]["applied"], true);
    assert_eq!(rw_resps[1]["result"]["isError"], false);
    assert_eq!(rw_resps[1]["result"]["structuredContent"]["passed"], true);
}

#[test]
fn mcp_binary_stdio_emits_only_valid_ndjson_on_stdout() {
    let ws = TempDir::new().unwrap();
    fs::write(ws.path().join("Dockerfile"), "FROM caddy:2.10-alpine\n").unwrap();
    fs::write(
        ws.path().join("Caddyfile"),
        "app.example.com {\n  tls {\n    curves x25519\n  }\n}\n",
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_lookapqc-mcp"))
        .arg("--workspace-root")
        .arg(ws.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "scan_cbom", "arguments": {}}})
        )
        .unwrap();
    }

    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout_str = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(lines.len(), 2);
    let init_resp: Value = serde_json::from_str(lines[0]).unwrap();
    let scan_resp: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(scan_resp["result"]["isError"], false);
    assert!(
        scan_resp["result"]["structuredContent"]["summary"]["blocked_by_pin"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let cbom16 = send_lines(
        &McpServer::new(McpServerPolicy::new(ws.path(), false, ProbePolicy::default()).unwrap()),
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "scan_cbom", "arguments": {"format": "cyclonedx", "cbom_spec": "1.6"}}}),
        ],
    );
    assert_eq!(cbom16[1]["result"]["isError"], false);
    assert_eq!(
        cbom16[1]["result"]["structuredContent"]["specVersion"],
        "1.6"
    );
}

#[test]
fn mcp_tools_list_declares_all_four_annotation_hints_and_tracks_probe_policy() {
    let ws = TempDir::new().unwrap();

    // 1. Default offline server: every tool declares all four boolean MCP hints, and
    //    `verify_sandbox` reports `openWorldHint: false`.
    let offline_server =
        McpServer::new(McpServerPolicy::new(ws.path(), false, ProbePolicy::default()).unwrap());
    let offline_resps = send_lines(
        &offline_server,
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})],
    );
    let offline_tools = offline_resps[0]["result"]["tools"].as_array().unwrap();
    assert_eq!(offline_tools.len(), 5);

    let expected_offline = [
        ("scan_cbom", true, false, true, false),
        ("plan_migration", true, false, true, false),
        ("apply_codemod", false, false, true, false),
        ("get_refactor_slice", true, false, true, false),
        ("verify_sandbox", true, false, true, false),
    ];
    for (name, ro, destr, idemp, open_world) in expected_offline {
        let tool = offline_tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool `{name}`"));
        let ann = tool["annotations"]
            .as_object()
            .unwrap_or_else(|| panic!("tool `{name}` missing annotations object"));
        assert_eq!(ann.get("readOnlyHint"), Some(&json!(ro)), "{name}");
        assert_eq!(ann.get("destructiveHint"), Some(&json!(destr)), "{name}");
        assert_eq!(ann.get("idempotentHint"), Some(&json!(idemp)), "{name}");
        assert_eq!(ann.get("openWorldHint"), Some(&json!(open_world)), "{name}");
    }

    // `apply_codemod` description covers both Phase 2 and Wave-1 codemod surfaces.
    let codemod_desc = offline_tools
        .iter()
        .find(|t| t["name"] == "apply_codemod")
        .unwrap()["description"]
        .as_str()
        .unwrap();
    for expected_surface in ["Nginx", "OpenSSH", "Go", "JSSE", "Dockerfile", "C#"] {
        assert!(
            codemod_desc.contains(expected_surface),
            "apply_codemod description missing `{expected_surface}`: {codemod_desc}"
        );
    }

    // 2. `--allow-network-probe` without any usable allowlisted host still refuses probes -> `openWorldHint: false`.
    for unusable_hosts in [
        vec![],
        vec!["  ".to_string(), ".".to_string(), "*.".to_string()],
    ] {
        let empty_allowlist_server = McpServer::new(
            McpServerPolicy::new(
                ws.path(),
                false,
                ProbePolicy {
                    allow_network_probe: true,
                    allowed_hosts: unusable_hosts,
                    ..ProbePolicy::default()
                },
            )
            .unwrap(),
        );
        let empty_resps = send_lines(
            &empty_allowlist_server,
            &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})],
        );
        let verify_empty = empty_resps[0]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "verify_sandbox")
            .unwrap();
        assert_eq!(verify_empty["annotations"]["openWorldHint"], json!(false));
    }

    // 3. `--allow-network-probe` with an allowlisted host -> `verify_sandbox` reports `openWorldHint: true`.
    let probe_server = McpServer::new(
        McpServerPolicy::new(
            ws.path(),
            false,
            ProbePolicy {
                allow_network_probe: true,
                allowed_hosts: vec!["staging.example.com".to_string()],
                ..ProbePolicy::default()
            },
        )
        .unwrap(),
    );
    let probe_resps = send_lines(
        &probe_server,
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})],
    );
    let verify_probe = probe_resps[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "verify_sandbox")
        .unwrap();
    assert_eq!(verify_probe["annotations"]["openWorldHint"], json!(true));

    // 4. Static `tool_definitions()` stays conservative (`openWorldHint: true`) and complete.
    let static_tools = lookapqc_mcp::tools::tool_definitions();
    assert_eq!(static_tools.len(), 5);
    let static_verify = static_tools
        .iter()
        .find(|t| t["name"] == "verify_sandbox")
        .unwrap();
    assert_eq!(static_verify["annotations"]["openWorldHint"], json!(true));
}
