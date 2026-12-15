mod agent;
mod audit;
mod json;
mod memory;
mod policy;
mod router;
mod snapshot;
mod util;

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use agent::{execute_approved, run_prompt, AgentContext};
use audit::AuditLog;
use json::{parse_json, JsonValue};
use memory::MemoryStore;
use policy::PolicyFirewall;
use router::ModelRouter;
use snapshot::SnapshotManager;
use util::url_decode;

pub struct AppState {
    pub started_at: Instant,
    pub webui_dir: PathBuf,
    pub policy: PolicyFirewall,
    pub audit: AuditLog,
    pub snapshots: SnapshotManager,
    pub memory: MemoryStore,
    pub router: ModelRouter,
}

impl AppState {
    pub fn new(data_dir: &Path, webui_dir: &Path) -> Result<Self, String> {
        Ok(Self {
            started_at: Instant::now(),
            webui_dir: webui_dir.to_path_buf(),
            policy: PolicyFirewall::new(),
            audit: AuditLog::new(data_dir)?,
            snapshots: SnapshotManager::new(data_dir)?,
            memory: MemoryStore::new(data_dir)?,
            router: ModelRouter::new(),
        })
    }
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, val: JsonValue) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            body: val.to_json_string().into_bytes(),
        }
    }

    fn ok_json(val: JsonValue) -> Self {
        Self::json(200, "OK", val)
    }

    fn err_json(status: u16, reason: &'static str, msg: &str) -> Self {
        Self::json(
            status,
            reason,
            JsonValue::obj(vec![
                ("ok", JsonValue::Bool(false)),
                ("error", JsonValue::str_val(msg)),
            ]),
        )
    }

    fn bytes(status: u16, reason: &'static str, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type,
            body,
        }
    }
}

fn main() {
    let addr = std::env::var("AIBOX_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let data_dir = PathBuf::from(
        std::env::var("AIBOX_DATA_DIR").unwrap_or_else(|_| "data".to_string()),
    );
    let webui_dir = PathBuf::from(
        std::env::var("AIBOX_WEBUI_DIR").unwrap_or_else(|_| "webui".to_string()),
    );

    let state = match AppState::new(&data_dir, &webui_dir) {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(e) => {
            eprintln!("Failed to initialize AI Box daemon: {}", e);
            std::process::exit(1);
        }
    };

    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind {}: {}", addr, e);
            std::process::exit(1);
        }
    };

    println!(
        "AI Box daemon listening on http://{} (data: {}, webui: {})",
        addr,
        data_dir.display(),
        webui_dir.display()
    );

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let state = Arc::clone(&state);
                thread::spawn(move || {
                    handle_connection(stream, state);
                });
            }
            Err(e) => eprintln!("Connection accept error: {}", e),
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<AppState>>) {
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(_) => return,
    };

    let resp = dispatch_request(&req.method, &req.target, &req.body, &state);
    write_http_response(&mut stream, &resp);
}

struct ParsedRequest {
    method: String,
    target: String,
    body: String,
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;

    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read error: {}", e))?;
        if n == 0 {
            return Err("eof before headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err("headers too large".to_string());
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or_else(|| "missing request line".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing method".to_string())?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| "missing target".to_string())?
        .to_string();

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body_bytes = buf[header_end..].to_vec();
    while body_bytes.len() < content_length {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("body read error: {}", e))?;
        if n == 0 {
            break;
        }
        body_bytes.extend_from_slice(&chunk[..n]);
    }
    body_bytes.truncate(content_length);

    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    Ok(ParsedRequest {
        method,
        target,
        body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
}

fn dispatch_request(
    method: &str,
    target: &str,
    body: &str,
    state: &Arc<Mutex<AppState>>,
) -> HttpResponse {
    if method == "OPTIONS" {
        return HttpResponse::bytes(204, "No Content", "text/plain", Vec::new());
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };

    // Static files from webui/
    if method == "GET" && !path.starts_with("/api/") {
        return serve_static(path, state);
    }

    let mut st = match state.lock() {
        Ok(g) => g,
        Err(_) => return HttpResponse::err_json(500, "Internal Server Error", "state lock poisoned"),
    };

    match (method, path) {
        ("GET", "/api/health") => HttpResponse::ok_json(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("status", JsonValue::str_val("healthy")),
        ])),

        ("GET", "/api/status") => {
            let uptime = st.started_at.elapsed().as_secs();
            let mode = st.router.mode().to_string();
            let counts = JsonValue::obj(vec![
                ("audit", JsonValue::uint_val(st.audit.count())),
                ("approvals_pending", JsonValue::uint_val(st.policy.pending_count())),
                ("approvals_total", JsonValue::uint_val(st.policy.list_approvals().len())),
                ("snapshots", JsonValue::uint_val(st.snapshots.count())),
                ("memory", JsonValue::uint_val(st.memory.count())),
            ]);
            HttpResponse::ok_json(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("uptime_secs", JsonValue::uint_val(uptime as usize)),
                ("model_mode", JsonValue::str_val(&mode)),
                ("counts", counts),
            ]))
        }

        ("POST", "/api/agent/run") => {
            let json = match parse_json(body) {
                Ok(j) => j,
                Err(e) => return HttpResponse::err_json(400, "Bad Request", &format!("invalid JSON: {}", e)),
            };
            let prompt = match json.get_str("prompt") {
                Some(p) => p.to_string(),
                None => return HttpResponse::err_json(400, "Bad Request", "missing 'prompt' string"),
            };

            let s = &mut *st;
            let mut ctx = AgentContext {
                policy: &mut s.policy,
                audit: &mut s.audit,
                snapshots: &mut s.snapshots,
                memory: &mut s.memory,
                router: &s.router,
            };
            let res = run_prompt(&prompt, &mut ctx);
            HttpResponse::ok_json(res.to_json())
        }

        ("GET", "/api/audit") => {
            let entries: Vec<JsonValue> = st.audit.list().iter().map(|e| e.to_json()).collect();
            let count = entries.len();
            HttpResponse::ok_json(JsonValue::obj(vec![
                ("entries", JsonValue::Array(entries)),
                ("count", JsonValue::uint_val(count)),
            ]))
        }

        ("GET", "/api/approvals") => {
            let approvals: Vec<JsonValue> = st
                .policy
                .list_approvals()
                .iter()
                .map(|a| a.to_json())
                .collect();
            let pending = st.policy.pending_count();
            HttpResponse::ok_json(JsonValue::obj(vec![
                ("approvals", JsonValue::Array(approvals)),
                ("pending_count", JsonValue::uint_val(pending)),
            ]))
        }

        ("POST", p) if p.starts_with("/api/approvals/") && p.ends_with("/decide") => {
            let id = p
                .trim_start_matches("/api/approvals/")
                .trim_end_matches("/decide");
            let json = match parse_json(body) {
                Ok(j) => j,
                Err(e) => return HttpResponse::err_json(400, "Bad Request", &format!("invalid JSON: {}", e)),
            };
            let approved = match json.get_bool("approved") {
                Some(b) => b,
                None => return HttpResponse::err_json(400, "Bad Request", "missing 'approved' boolean"),
            };

            let req = match st.policy.decide(id, approved) {
                Ok(r) => r,
                Err(e) => return HttpResponse::err_json(404, "Not Found", &e),
            };

            let s = &mut *st;
            let mut ctx = AgentContext {
                policy: &mut s.policy,
                audit: &mut s.audit,
                snapshots: &mut s.snapshots,
                memory: &mut s.memory,
                router: &s.router,
            };
            let (snap_id, msg) = execute_approved(&req.action, &req.target, approved, &mut ctx);

            HttpResponse::ok_json(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("approval", req.to_json()),
                (
                    "snapshot_id",
                    match snap_id {
                        Some(sid) => JsonValue::str_val(&sid),
                        None => JsonValue::Null,
                    },
                ),
                ("message", JsonValue::str_val(&msg)),
            ]))
        }

        ("GET", "/api/snapshots") => {
            let snaps: Vec<JsonValue> = st.snapshots.list().iter().map(|s| s.to_json()).collect();
            let count = snaps.len();
            HttpResponse::ok_json(JsonValue::obj(vec![
                ("snapshots", JsonValue::Array(snaps)),
                ("count", JsonValue::uint_val(count)),
            ]))
        }

        ("POST", p) if p.starts_with("/api/undo/") => {
            let id = p.trim_start_matches("/api/undo/");
            match st.snapshots.undo(id) {
                Ok(rec) => {
                    let msg = format!(
                        "Rolled back {} (data/sandbox/{})",
                        rec.id, rec.target_path
                    );
                    let _ = st.audit.record(
                        "snapshot.undo",
                        "Low",
                        "executed",
                        Some(rec.id.clone()),
                        &msg,
                    );
                    HttpResponse::ok_json(JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(true)),
                        ("snapshot", rec.to_json()),
                        ("message", JsonValue::str_val(&msg)),
                    ]))
                }
                Err(e) => HttpResponse::err_json(404, "Not Found", &e),
            }
        }

        ("GET", "/api/memory") => {
            let q = query.and_then(|qs| {
                qs.split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .find(|(k, _)| *k == "q")
                    .map(|(_, v)| url_decode(v))
            });
            let list = match q {
                Some(ref term) => st.memory.search(term),
                None => st.memory.list().to_vec(),
            };
            let entries: Vec<JsonValue> = list.iter().map(|e| e.to_json()).collect();
            let count = entries.len();
            HttpResponse::ok_json(JsonValue::obj(vec![
                ("entries", JsonValue::Array(entries)),
                ("count", JsonValue::uint_val(count)),
            ]))
        }

        ("POST", "/api/memory") => {
            let json = match parse_json(body) {
                Ok(j) => j,
                Err(e) => return HttpResponse::err_json(400, "Bad Request", &format!("invalid JSON: {}", e)),
            };
            let key = match json.get_str("key") {
                Some(k) => k.to_string(),
                None => return HttpResponse::err_json(400, "Bad Request", "missing 'key' string"),
            };
            let value = match json.get_str("value") {
                Some(v) => v.to_string(),
                None => return HttpResponse::err_json(400, "Bad Request", "missing 'value' string"),
            };

            match st.memory.add(&key, &value) {
                Ok(entry) => {
                    let _ = st.audit.record(
                        "memory.access",
                        "Low",
                        "allowed",
                        None,
                        &format!("Stored encrypted memory '{}'", entry.key),
                    );
                    HttpResponse::ok_json(JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(true)),
                        ("entry", entry.to_json()),
                    ]))
                }
                Err(e) => HttpResponse::err_json(400, "Bad Request", &e),
            }
        }

        ("GET", "/api/policy") => {
            let rules: Vec<JsonValue> = st.policy.rules().iter().map(|r| r.to_json()).collect();
            HttpResponse::ok_json(JsonValue::obj(vec![("rules", JsonValue::Array(rules))]))
        }

        _ => HttpResponse::err_json(404, "Not Found", &format!("unknown endpoint: {} {}", method, path)),
    }
}

fn serve_static(path: &str, state: &Arc<Mutex<AppState>>) -> HttpResponse {
    let rel = match path {
        "/" | "/index.html" => "index.html",
        "/app.js" => "app.js",
        "/styles.css" => "styles.css",
        _ => return HttpResponse::err_json(404, "Not Found", "static file not found"),
    };

    let content_type = if rel.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if rel.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if rel.ends_with(".css") {
        "text/css; charset=utf-8"
    } else {
        "application/octet-stream"
    };

    let webui_dir = match state.lock() {
        Ok(s) => s.webui_dir.clone(),
        Err(_) => return HttpResponse::err_json(500, "Internal Server Error", "lock failed"),
    };

    let full_path = webui_dir.join(rel);
    match fs::read(&full_path) {
        Ok(bytes) => HttpResponse::bytes(200, "OK", content_type, bytes),
        Err(_) => HttpResponse::err_json(
            404,
            "Not Found",
            &format!("{} not found in {}", rel, webui_dir.display()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::now_unix_secs;

    #[test]
    fn test_http_api_end_to_end_dispatch() {
        let dir = std::env::temp_dir().join(format!("aibox_api_test_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);

        let state = Arc::new(Mutex::new(AppState::new(&dir, Path::new("webui")).unwrap()));

        // Health
        let r = dispatch_request("GET", "/api/health", "", &state);
        assert_eq!(r.status, 200);
        let j = parse_json(&String::from_utf8_lossy(&r.body)).unwrap();
        assert_eq!(j.get_bool("ok"), Some(true));

        // Agent write + snapshot + undo
        let r = dispatch_request(
            "POST",
            "/api/agent/run",
            r#"{"prompt":"write demo.txt: hello api"}"#,
            &state,
        );
        assert_eq!(r.status, 200);
        let j = parse_json(&String::from_utf8_lossy(&r.body)).unwrap();
        assert_eq!(j.get_str("status"), Some("completed"));
        let snap_id = j.get_str("snapshot_id").unwrap().to_string();

        let r = dispatch_request("POST", &format!("/api/undo/{}", snap_id), "", &state);
        assert_eq!(r.status, 200);
        assert!(!dir.join("sandbox/demo.txt").exists());

        // High risk approval + decide
        let r = dispatch_request(
            "POST",
            "/api/agent/run",
            r#"{"prompt":"run shell check uname -a"}"#,
            &state,
        );
        let j = parse_json(&String::from_utf8_lossy(&r.body)).unwrap();
        assert_eq!(j.get_str("status"), Some("pending_approval"));
        let appr_id = j.get_str("approval_id").unwrap().to_string();

        let r = dispatch_request(
            "POST",
            &format!("/api/approvals/{}/decide", appr_id),
            r#"{"approved":true}"#,
            &state,
        );
        assert_eq!(r.status, 200);

        // Memory add + search
        let r = dispatch_request(
            "POST",
            "/api/memory",
            r#"{"key":"team","value":"aibox"}"#,
            &state,
        );
        assert_eq!(r.status, 200);
        let r = dispatch_request("GET", "/api/memory?q=aibox", "", &state);
        assert_eq!(r.status, 200);
        let j = parse_json(&String::from_utf8_lossy(&r.body)).unwrap();
        assert_eq!(j.get("count").and_then(|v| v.as_f64()), Some(1.0));

        // Status & Policy
        let r = dispatch_request("GET", "/api/status", "", &state);
        assert_eq!(r.status, 200);
        let r = dispatch_request("GET", "/api/policy", "", &state);
        assert_eq!(r.status, 200);

        let _ = fs::remove_dir_all(&dir);
    }
}
