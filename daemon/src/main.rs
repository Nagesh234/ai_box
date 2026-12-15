mod agent;
mod audit;
mod json;
mod memory;
mod policy;
mod router;
mod snapshot;
mod util;

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use agent::{execute_approved, run_prompt, AgentContext};
use audit::AuditLog;
use json::{parse_json, JsonValue};
use memory::MemoryStore;
use policy::PolicyFirewall;
use router::ModelRouter;
use snapshot::SnapshotManager;
use util::{hex_encode, random_bytes, url_decode};

pub struct AppState {
    pub started_at: Instant,
    pub webui_dir: PathBuf,
    api_token: String,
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
            api_token: load_or_create_api_token(data_dir)?,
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

    let active_connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if active_connections
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                        (current < 32).then_some(current + 1)
                    })
                    .is_err()
                {
                    drop(stream);
                    continue;
                }
                let state = Arc::clone(&state);
                let port = addr.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(8080);
                let connection_guard = ConnectionGuard(Arc::clone(&active_connections));
                thread::spawn(move || {
                    let _connection_guard = connection_guard;
                    handle_connection(stream, state, port);
                });
            }
            Err(e) => eprintln!("Connection accept error: {}", e),
        }
    }
}

struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<AppState>>, port: u16) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(resp) => {
            write_http_response(&mut stream, &resp);
            return;
        }
    };

    let token = state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .api_token
        .clone();
    if let Some(resp) = validate_request(&req, &token, port) {
        write_http_response(&mut stream, &resp);
        return;
    }
    let resp = dispatch_request(&req.method, &req.target, &req.body, &state);
    write_http_response(&mut stream, &resp);
}

struct ParsedRequest {
    method: String,
    target: String,
    body: String,
    headers: std::collections::HashMap<String, String>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest, HttpResponse> {
    const REQUEST_DEADLINE: Duration = Duration::from_secs(15);
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;

    loop {
        let n = read_request_chunk(stream, &mut chunk, deadline, "read error")?;
        if n == 0 {
            return Err(HttpResponse::err_json(400, "Bad Request", "eof before headers"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            if pos + 4 > 64 * 1024 {
                return Err(HttpResponse::err_json(431, "Request Header Fields Too Large", "headers exceed 64 KiB"));
            }
            header_end = pos + 4;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err(HttpResponse::err_json(431, "Request Header Fields Too Large", "headers exceed 64 KiB"));
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or_else(|| HttpResponse::err_json(400, "Bad Request", "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpResponse::err_json(400, "Bad Request", "missing method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| HttpResponse::err_json(400, "Bad Request", "missing target"))?
        .to_string();

    let mut content_length: usize = 0;
    let mut headers = std::collections::HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }

    if content_length > 1024 * 1024 {
        return Err(HttpResponse::err_json(413, "Payload Too Large", "request body exceeds 1 MiB"));
    }

    let mut body_bytes = buf[header_end..].to_vec();
    while body_bytes.len() < content_length {
        let n = read_request_chunk(stream, &mut chunk, deadline, "body read error")?;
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
        headers,
    })
}

fn read_request_chunk(
    stream: &mut TcpStream,
    chunk: &mut [u8],
    deadline: Instant,
    context: &str,
) -> Result<usize, HttpResponse> {
    let now = Instant::now();
    if now >= deadline {
        return Err(HttpResponse::err_json(408, "Request Timeout", "request exceeded 15-second deadline"));
    }
    let remaining = deadline.saturating_duration_since(now);
    let timeout = remaining.min(Duration::from_secs(10));
    stream.set_read_timeout(Some(timeout)).map_err(|e| {
        HttpResponse::err_json(400, "Bad Request", &format!("failed to set read timeout: {}", e))
    })?;
    match stream.read(chunk) {
        Ok(n) => {
            if Instant::now() >= deadline {
                Err(HttpResponse::err_json(408, "Request Timeout", "request exceeded 15-second deadline"))
            } else {
                Ok(n)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => {
            Err(HttpResponse::err_json(408, "Request Timeout", "request read timed out"))
        }
        Err(e) => Err(HttpResponse::err_json(400, "Bad Request", &format!("{}: {}", context, e))),
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };

    // Static files from webui/
    if method == "GET" && !path.starts_with("/api/") {
        return serve_static(path, state);
    }

    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());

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

            let router = st.router.clone();
            let (mut res, pending_call) = {
                let s = &mut *st;
                let mut ctx = AgentContext {
                    policy: &mut s.policy,
                    audit: &mut s.audit,
                    snapshots: &mut s.snapshots,
                    memory: &mut s.memory,
                    router: &router,
                    defer_router: true,
                    pending_router_call: None,
                };
                let result = run_prompt(&prompt, &mut ctx);
                (result, ctx.pending_router_call.take())
            };
            drop(st);
            if let Some((prompt, context)) = pending_call {
                let routed = router.generate(&prompt, &context);
                res.reply = routed.reply;
                res.model_mode = routed.mode;
            }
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
                defer_router: false,
                pending_router_call: None,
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

fn load_or_create_api_token(data_dir: &Path) -> Result<String, String> {
    if let Ok(token) = std::env::var("AIBOX_API_TOKEN") {
        if token.len() >= 32 {
            return Ok(token);
        }
        return Err("AIBOX_API_TOKEN must be at least 32 characters".to_string());
    }

    fs::create_dir_all(data_dir).map_err(|e| format!("failed to create data dir: {}", e))?;
    let path = data_dir.join("api.token");
    if path.exists() {
        let metadata = fs::metadata(&path)
            .map_err(|e| format!("failed to read api.token metadata: {}", e))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "api.token has group/world permissions; fix with: chmod 600 {}",
                path.display()
            ));
        }
    }
    match fs::read_to_string(&path) {
        Ok(token) if !token.trim().is_empty() => return Ok(token.trim().to_string()),
        Ok(_) => return Err("api.token is empty".to_string()),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("failed to read api.token: {}", e));
        }
        Err(_) => {}
    }

    let token = hex_encode(&random_bytes::<32>()?);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("failed to create api.token: {}", e))?;
    file.write_all(token.as_bytes())
        .map_err(|e| format!("failed to write api.token: {}", e))?;
    Ok(token)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut difference = a.len() ^ b.len();
    for (i, expected_byte) in b.iter().enumerate() {
        difference |= usize::from(a.get(i).copied().unwrap_or(0) ^ expected_byte);
    }
    difference == 0
}

fn validate_request(req: &ParsedRequest, token: &str, port: u16) -> Option<HttpResponse> {
    let host = req.headers.get("host").map(String::as_str).unwrap_or("");
    if host != format!("127.0.0.1:{}", port) && host != format!("localhost:{}", port) {
        return Some(HttpResponse::err_json(403, "Forbidden", "invalid Host header"));
    }

    let (path, _) = req.target.split_once('?').unwrap_or((&req.target, ""));
    let is_public_health = req.method == "GET" && path == "/api/health";
    if path.starts_with("/api/") && !is_public_health {
        let expected = req.headers.get("authorization").and_then(|value| value.strip_prefix("Bearer "));
        if !expected.is_some_and(|candidate| constant_time_eq(candidate.as_bytes(), token.as_bytes())) {
            return Some(HttpResponse::err_json(401, "Unauthorized", "authentication required"));
        }
    }

    if req.method == "POST" {
        let content_type = req.headers.get("content-type").map(String::as_str).unwrap_or("");
        let mime = content_type.split(';').next().unwrap_or("").trim();
        if !mime.eq_ignore_ascii_case("application/json") {
            return Some(HttpResponse::err_json(415, "Unsupported Media Type", "Content-Type must be application/json"));
        }
    }
    None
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

    let webui_dir = state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .webui_dir
        .clone();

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
    use std::os::unix::fs::PermissionsExt;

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

    #[test]
    fn test_request_authentication_host_and_content_type() {
        let dir = std::env::temp_dir().join(format!("aibox_auth_test_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);
        let state = Arc::new(Mutex::new(AppState::new(&dir, Path::new("webui")).unwrap()));
        let token = state.lock().unwrap_or_else(|e| e.into_inner()).api_token.clone();
        assert_eq!(fs::metadata(dir.join("api.token")).unwrap().permissions().mode() & 0o777, 0o600);
        let request = |method: &str, target: &str, host: &str, authorization: Option<&str>, content_type: Option<&str>| {
            let mut headers = std::collections::HashMap::from([("host".to_string(), host.to_string())]);
            if let Some(value) = authorization { headers.insert("authorization".to_string(), value.to_string()); }
            if let Some(value) = content_type { headers.insert("content-type".to_string(), value.to_string()); }
            ParsedRequest { method: method.to_string(), target: target.to_string(), body: "{}".to_string(), headers }
        };

        for authorization in [None, Some("Bearer wrong")] {
            let req = request("GET", "/api/status", "127.0.0.1:8080", authorization, None);
            assert_eq!(validate_request(&req, &token, 8080).unwrap().status, 401);
        }
        let req = request("GET", "/api/status", "127.0.0.1:8080", Some(&format!("Bearer {}", token)), None);
        assert!(validate_request(&req, &token, 8080).is_none());
        assert_eq!(dispatch_request(&req.method, &req.target, &req.body, &state).status, 200);

        let req = request("GET", "/api/status", "evil.example", Some(&format!("Bearer {}", token)), None);
        assert_eq!(validate_request(&req, &token, 8080).unwrap().status, 403);
        let req = request("POST", "/api/memory", "localhost:8080", Some(&format!("Bearer {}", token)), Some("text/plain"));
        assert_eq!(validate_request(&req, &token, 8080).unwrap().status, 415);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_request_body_limit_returns_413() {
        use std::net::SocketAddr;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            match read_http_request(&mut stream) {
                Err(response) => response.status,
                Ok(_) => 200,
            }
        });
        let mut client = TcpStream::connect(addr).unwrap();
        write!(client, "POST /api/memory HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n", addr.port(), 1024 * 1024 + 1).unwrap();
        assert_eq!(server.join().unwrap(), 413);
    }

    #[test]
    fn test_slow_client_hits_total_request_deadline() {
        use std::net::SocketAddr;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            match read_http_request(&mut stream) {
                Err(response) => response.status,
                Ok(_) => 200,
            }
        });
        let mut client = TcpStream::connect(addr).unwrap();
        for byte in [b'G', b'E', b'T'] {
            let _ = client.write_all(&[byte]);
            thread::sleep(Duration::from_secs(5));
        }
        assert_eq!(server.join().unwrap(), 408);
    }

    #[test]
    fn test_api_token_file_permissions_are_restricted() {
        let dir = std::env::temp_dir().join(format!("aibox_token_mode_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let token_path = dir.join("api.token");
        fs::write(&token_path, "x".repeat(32)).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o640)).unwrap();
        let err = load_or_create_api_token(&dir).unwrap_err();
        assert!(err.contains("chmod 600"));
        let _ = fs::remove_dir_all(&dir);
    }
}
