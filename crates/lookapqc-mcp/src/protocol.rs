use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

use crate::policy::McpServerPolicy;
use crate::tools::{ToolDispatchError, call_tool, tool_definitions_for_policy};

pub const MAX_JSONRPC_LINE_BYTES: usize = 4 * 1024 * 1024;
const PREFERRED_PROTOCOL: &str = "2025-03-26";
const FALLBACK_PROTOCOL: &str = "2024-11-05";

pub struct McpServer {
    policy: McpServerPolicy,
}

impl McpServer {
    pub fn new(policy: McpServerPolicy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &McpServerPolicy {
        &self.policy
    }

    /// Runs the synchronous newline-delimited JSON-RPC 2.0 MCP loop until EOF or oversized frame.
    pub fn serve<R: BufRead, W: Write>(&self, mut reader: R, mut writer: W) -> io::Result<()> {
        loop {
            match read_bounded_line(&mut reader, MAX_JSONRPC_LINE_BYTES)? {
                LineRead::Eof => break,
                LineRead::TooLarge => {
                    let err_resp = rpc_error(
                        Value::Null,
                        -32600,
                        "invalid Request: frame exceeds 4 MiB limit",
                    );
                    write_json_line(&mut writer, &err_resp)?;
                    // Abort stream immediately so unbounded non-newline flood cannot hang server.
                    break;
                }
                LineRead::InvalidUtf8 => {
                    let err_resp = rpc_error(
                        Value::Null,
                        -32700,
                        "parse error: invalid UTF-8 in JSON-RPC frame",
                    );
                    write_json_line(&mut writer, &err_resp)?;
                }
                LineRead::Line(line) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(resp) = self.handle_line(trimmed) {
                        write_json_line(&mut writer, &resp)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC request or batch frame, returning `None` if all entries are notifications.
    pub fn handle_line(&self, line: &str) -> Option<Value> {
        let parsed: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                return Some(rpc_error(
                    Value::Null,
                    -32700,
                    &format!("parse error: {err}"),
                ));
            }
        };

        match parsed {
            Value::Array(items) => {
                if items.is_empty() {
                    return Some(rpc_error(
                        Value::Null,
                        -32600,
                        "invalid Request: empty batch array",
                    ));
                }
                let mut batch_resps = Vec::new();
                for item in items {
                    if let Some(resp) = self.handle_single_value(item) {
                        batch_resps.push(resp);
                    }
                }
                if batch_resps.is_empty() {
                    None
                } else {
                    Some(Value::Array(batch_resps))
                }
            }
            other => self.handle_single_value(other),
        }
    }

    fn handle_single_value(&self, val: Value) -> Option<Value> {
        let Value::Object(mut map) = val else {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "invalid Request: expected JSON object",
            ));
        };

        let has_id = map.contains_key("id");
        let req_id = if has_id {
            let id_val = map.remove("id").unwrap_or(Value::Null);
            let valid_id = match &id_val {
                Value::Null | Value::String(_) => true,
                Value::Number(n) => n.is_i64() || n.is_u64(),
                Value::Bool(_) | Value::Array(_) | Value::Object(_) => false,
            };
            if !valid_id {
                return Some(rpc_error(
                    Value::Null,
                    -32600,
                    "invalid Request: `id` must be string, integer, or null",
                ));
            }
            Some(id_val)
        } else {
            None
        };

        let Some(jsonrpc_str) = map.get("jsonrpc").and_then(Value::as_str) else {
            return Some(rpc_error(
                req_id.unwrap_or(Value::Null),
                -32600,
                "invalid Request: missing or non-string `jsonrpc`",
            ));
        };
        if jsonrpc_str != "2.0" {
            return Some(rpc_error(
                req_id.unwrap_or(Value::Null),
                -32600,
                "invalid Request: `jsonrpc` must be \"2.0\"",
            ));
        }

        let Some(method) = map
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return Some(rpc_error(
                req_id.unwrap_or(Value::Null),
                -32600,
                "invalid Request: missing or non-string `method`",
            ));
        };

        // Notifications explicitly omit the `"id"` key; `"id": null` IS a request.
        let id = req_id?;
        let params = map.remove("params").unwrap_or(Value::Null);

        match method.as_str() {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(PREFERRED_PROTOCOL);
                let negotiated = if requested == FALLBACK_PROTOCOL {
                    FALLBACK_PROTOCOL
                } else {
                    PREFERRED_PROTOCOL
                };
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": {
                                "listChanged": false
                            }
                        },
                        "serverInfo": {
                            "name": "lookapqc-mcp",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                }))
            }
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": tool_definitions_for_policy(&self.policy)
                }
            })),
            "tools/call" => Some(self.handle_tools_call(id, params)),
            other => Some(rpc_error(
                id,
                -32601,
                &format!("method not found: `{other}`"),
            )),
        }
    }

    fn handle_tools_call(&self, req_id: Value, params: Value) -> Value {
        let Some(obj) = params.as_object() else {
            return rpc_error(req_id, -32602, "tools/call params must be an object");
        };
        let Some(name) = obj.get("name").and_then(Value::as_str) else {
            return rpc_error(req_id, -32602, "tools/call params require string `name`");
        };
        let arguments = obj.get("arguments").cloned().unwrap_or_else(|| json!({}));

        match call_tool(&self.policy, name, arguments) {
            Ok(structured) => {
                let compact_text =
                    serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_string());
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": compact_text
                            }
                        ],
                        "structuredContent": structured,
                        "isError": false
                    }
                })
            }
            Err(ToolDispatchError::InvalidParams(msg)) => rpc_error(req_id, -32602, &msg),
            Err(ToolDispatchError::ToolExecutionError(msg)) => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": msg
                        }
                    ],
                    "isError": true
                }
            }),
        }
    }
}

enum LineRead {
    Eof,
    Line(String),
    TooLarge,
    InvalidUtf8,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<LineRead> {
    let mut buf: Vec<u8> = Vec::new();

    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(LineRead::Eof);
            }
            break;
        }

        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > limit {
                reader.consume(pos + 1);
                return Ok(LineRead::TooLarge);
            }
            buf.extend_from_slice(&chunk[..pos]);
            reader.consume(pos + 1);
            break;
        } else {
            if buf.len() + chunk.len() > limit {
                return Ok(LineRead::TooLarge);
            }
            buf.extend_from_slice(chunk);
            let consumed = chunk.len();
            reader.consume(consumed);
        }
    }

    match String::from_utf8(buf) {
        Ok(s) => Ok(LineRead::Line(s)),
        Err(_) => Ok(LineRead::InvalidUtf8),
    }
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value).map_err(|e| io::Error::other(e.to_string()))?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}
