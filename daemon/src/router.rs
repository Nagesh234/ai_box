use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::json::{parse_json, JsonValue};

#[derive(Debug, Clone)]
pub struct RouterResponse {
    pub mode: String,
    pub model: String,
    pub reply: String,
}

#[derive(Clone)]
pub struct ModelRouter {
    llama_url: Option<String>,
    cloud_url: Option<String>,
}

impl ModelRouter {
    pub fn new() -> Self {
        let llama_url = std::env::var("AIBOX_LLAMA_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let cloud_url = std::env::var("AIBOX_CLOUD_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        Self {
            llama_url,
            cloud_url,
        }
    }

    pub fn mode(&self) -> &'static str {
        if self.llama_url.is_some() {
            "local-llama"
        } else if self.cloud_url.is_some() {
            "cloud-fallback"
        } else {
            "demo-responder"
        }
    }

    pub fn generate(&self, prompt: &str, context: &str) -> RouterResponse {
        if let Some(url) = &self.llama_url {
            if let Ok(reply) = try_http_completion(url, prompt, context) {
                return RouterResponse {
                    mode: "local-llama".to_string(),
                    model: "llama.cpp-local".to_string(),
                    reply,
                };
            }
        }

        if let Some(url) = &self.cloud_url {
            if let Ok(reply) = try_http_completion(url, prompt, context) {
                return RouterResponse {
                    mode: "cloud-fallback".to_string(),
                    model: "cloud-fallback-llm".to_string(),
                    reply,
                };
            }
        }

        // Built-in deterministic demo responder
        let reply = deterministic_demo_reply(prompt, context);
        RouterResponse {
            mode: "demo-responder".to_string(),
            model: "aibox-demo-v1".to_string(),
            reply,
        }
    }
}

fn deterministic_demo_reply(prompt: &str, context: &str) -> String {
    if !context.is_empty() {
        return format!("[demo-responder] {}", context);
    }
    let lower = prompt.to_lowercase();
    if lower.contains("hello") || lower.contains("hi") {
        "[demo-responder] AI Box daemon is online. All actions are policy-checked, audited, and sandboxed.".to_string()
    } else if lower.contains("help") {
        "[demo-responder] Try: 'write note hello.txt: my note', 'read hello.txt', 'remember key=value', 'recall key', or 'run shell check uname -a'.".to_string()
    } else {
        format!(
            "[demo-responder] Processed safely in read-only mode. Prompt summary: \"{}\"",
            prompt.trim()
        )
    }
}

fn try_http_completion(url: &str, prompt: &str, context: &str) -> Result<String, String> {
    let stripped = url
        .trim()
        .strip_prefix("http://")
        .unwrap_or_else(|| url.trim());
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/completion"),
    };

    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| format!("dns failed: {}", e))?
        .next()
        .ok_or_else(|| "no socket addr".to_string())?;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
        .map_err(|e| format!("connect failed: {}", e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let full_prompt = if context.is_empty() {
        prompt.to_string()
    } else {
        format!("{}\nContext: {}", prompt, context)
    };

    let body = JsonValue::obj(vec![
        ("prompt", JsonValue::str_val(&full_prompt)),
        ("n_predict", JsonValue::int_val(128)),
    ])
    .to_json_string();

    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        host_port,
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {}", e))?;

    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("read failed: {}", e))?;

    let body_part = resp
        .split("\r\n\r\n")
        .nth(1)
        .ok_or_else(|| "malformed HTTP response".to_string())?;

    if let Ok(json) = parse_json(body_part) {
        if let Some(content) = json.get_str("content").or_else(|| json.get_str("response")) {
            return Ok(content.trim().to_string());
        }
    }
    Err("no completion content in response".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_demo_responder_default() {
        let router = ModelRouter {
            llama_url: None,
            cloud_url: None,
        };
        assert_eq!(router.mode(), "demo-responder");
        let resp = router.generate("hello", "");
        assert_eq!(resp.mode, "demo-responder");
        assert!(resp.reply.contains("AI Box daemon is online"));
    }
}
