use std::fs;

use crate::audit::AuditLog;
use crate::json::JsonValue;
use crate::memory::MemoryStore;
use crate::policy::{PolicyDecision, PolicyFirewall, RiskLevel};
use crate::router::ModelRouter;
use crate::snapshot::SnapshotManager;

pub struct AgentContext<'a> {
    pub policy: &'a mut PolicyFirewall,
    pub audit: &'a mut AuditLog,
    pub snapshots: &'a mut SnapshotManager,
    pub memory: &'a mut MemoryStore,
    pub router: &'a ModelRouter,
    pub defer_router: bool,
    pub pending_router_call: Option<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct AgentRunResult {
    pub status: String, // "completed", "pending_approval", "denied", "error"
    pub action: String,
    pub risk: String,
    pub decision: String,
    pub reply: String,
    pub model_mode: String,
    pub snapshot_id: Option<String>,
    pub approval_id: Option<String>,
    pub audit_id: Option<String>,
}

impl AgentRunResult {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("status", JsonValue::str_val(&self.status)),
            ("action", JsonValue::str_val(&self.action)),
            ("risk", JsonValue::str_val(&self.risk)),
            ("decision", JsonValue::str_val(&self.decision)),
            ("reply", JsonValue::str_val(&self.reply)),
            ("model_mode", JsonValue::str_val(&self.model_mode)),
            (
                "snapshot_id",
                match &self.snapshot_id {
                    Some(s) => JsonValue::str_val(s),
                    None => JsonValue::Null,
                },
            ),
            (
                "approval_id",
                match &self.approval_id {
                    Some(s) => JsonValue::str_val(s),
                    None => JsonValue::Null,
                },
            ),
            (
                "audit_id",
                match &self.audit_id {
                    Some(s) => JsonValue::str_val(s),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}

#[derive(Debug, Clone)]
enum ParsedIntent {
    WriteFile { path: String, content: String },
    ReadFile { path: Option<String> },
    DeleteFile { path: String },
    MemoryAdd { key: String, value: String },
    MemorySearch { query: String },
    ShellCommand { cmd: String },
    NetworkRequest { url: String },
    Chat,
}

impl ParsedIntent {
    fn action_name(&self) -> &'static str {
        match self {
            ParsedIntent::WriteFile { .. } => "sandbox.write",
            ParsedIntent::ReadFile { .. } => "sandbox.read",
            ParsedIntent::DeleteFile { .. } => "sandbox.delete",
            ParsedIntent::MemoryAdd { .. } | ParsedIntent::MemorySearch { .. } => "memory.access",
            ParsedIntent::ShellCommand { .. } => "system.shell",
            ParsedIntent::NetworkRequest { .. } => "network.egress",
            ParsedIntent::Chat => "agent.chat",
        }
    }

    fn target(&self) -> String {
        match self {
            ParsedIntent::WriteFile { path, .. }
            | ParsedIntent::ReadFile { path: Some(path) }
            | ParsedIntent::DeleteFile { path } => path.clone(),
            ParsedIntent::ReadFile { path: None } => "sandbox/".to_string(),
            ParsedIntent::MemoryAdd { key, .. } => key.clone(),
            ParsedIntent::MemorySearch { query } => query.clone(),
            ParsedIntent::ShellCommand { cmd } => cmd.clone(),
            ParsedIntent::NetworkRequest { url } => url.clone(),
            ParsedIntent::Chat => "chat".to_string(),
        }
    }
}

pub fn run_prompt(prompt: &str, ctx: &mut AgentContext<'_>) -> AgentRunResult {
    let trimmed = prompt.trim();
    if trimmed.is_empty() {
        return AgentRunResult {
            status: "error".to_string(),
            action: "agent.chat".to_string(),
            risk: "Low".to_string(),
            decision: "deny".to_string(),
            reply: "Prompt cannot be empty.".to_string(),
            model_mode: ctx.router.mode().to_string(),
            snapshot_id: None,
            approval_id: None,
            audit_id: None,
        };
    }

    let intent = parse_intent(trimmed);
    let action = intent.action_name();
    let (risk, decision, reason) = ctx.policy.evaluate(action, trimmed);

    match decision {
        PolicyDecision::Deny => {
            let summary = format!("Denied '{}' ({}): {}", action, trimmed, reason);
            let aud = ctx
                .audit
                .record(action, risk.as_str(), "denied", None, &summary)
                .ok();
            AgentRunResult {
                status: "denied".to_string(),
                action: action.to_string(),
                risk: risk.as_str().to_string(),
                decision: "deny".to_string(),
                reply: format!("Blocked by Policy Firewall: {}", reason),
                model_mode: ctx.router.mode().to_string(),
                snapshot_id: None,
                approval_id: None,
                audit_id: aud.map(|a| a.id),
            }
        }
        PolicyDecision::Ask => {
            let target = intent.target();
            let desc = format!("High-risk action '{}' on '{}'", action, target);
            let req = match ctx
                .policy
                .enqueue_approval(action, &desc, risk, trimmed, &target)
            {
                Ok(req) => req,
                Err(e) => return AgentRunResult {
                    status: "error".to_string(),
                    action: action.to_string(),
                    risk: risk.as_str().to_string(),
                    decision: "ask".to_string(),
                    reply: format!("Could not create approval request: {}", e),
                    model_mode: ctx.router.mode().to_string(),
                    snapshot_id: None,
                    approval_id: None,
                    audit_id: None,
                },
            };
            let summary = format!(
                "Paused '{}' for human approval ({}): {}",
                action, req.id, trimmed
            );
            let aud = ctx
                .audit
                .record(action, risk.as_str(), "pending_approval", None, &summary)
                .ok();
            AgentRunResult {
                status: "pending_approval".to_string(),
                action: action.to_string(),
                risk: risk.as_str().to_string(),
                decision: "ask".to_string(),
                reply: format!(
                    "Action paused for approval ({}). Approve or deny '{}' in Approvals.",
                    req.id, desc
                ),
                model_mode: ctx.router.mode().to_string(),
                snapshot_id: None,
                approval_id: Some(req.id),
                audit_id: aud.map(|a| a.id),
            }
        }
        PolicyDecision::Allow => execute_allowed(trimmed, intent, risk, ctx),
    }
}

fn execute_allowed(
    prompt: &str,
    intent: ParsedIntent,
    risk: RiskLevel,
    ctx: &mut AgentContext<'_>,
) -> AgentRunResult {
    let action = intent.action_name();
    let mode = ctx.router.mode().to_string();

    match intent {
        ParsedIntent::WriteFile { path, content } => {
            let resolved = match ctx.snapshots.resolve_sandbox_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    let aud = ctx
                        .audit
                        .record(action, "High", "denied", None, &format!("Blocked write: {}", e))
                        .ok();
                    return AgentRunResult {
                        status: "denied".to_string(),
                        action: action.to_string(),
                        risk: "High".to_string(),
                        decision: "deny".to_string(),
                        reply: format!("Blocked invalid path: {}", e),
                        model_mode: mode,
                        snapshot_id: None,
                        approval_id: None,
                        audit_id: aud.map(|a| a.id),
                    };
                }
            };

            let snap = match ctx.snapshots.create_snapshot(&path, action) {
                Ok(s) => s,
                Err(e) => {
                    return AgentRunResult {
                        status: "error".to_string(),
                        action: action.to_string(),
                        risk: risk.as_str().to_string(),
                        decision: "allow".to_string(),
                        reply: format!("Snapshot failed: {}", e),
                        model_mode: mode,
                        snapshot_id: None,
                        approval_id: None,
                        audit_id: None,
                    };
                }
            };

            let full_path = resolved.full;
            if let Some(parent) = full_path.parent() {
                if let Err(e) = fs::create_dir_all(parent) {
                    return AgentRunResult {
                        status: "error".to_string(),
                        action: action.to_string(),
                        risk: risk.as_str().to_string(),
                        decision: "allow".to_string(),
                        reply: format!("Failed to create sandbox parent directory: {}", e),
                        model_mode: mode,
                        snapshot_id: Some(snap.id),
                        approval_id: None,
                        audit_id: None,
                    };
                }
            }
            let full_path = match ctx.snapshots.resolve_sandbox_path(&path) {
                Ok(resolved) => resolved.full,
                Err(e) => return AgentRunResult {
                    status: "denied".to_string(),
                    action: action.to_string(),
                    risk: "High".to_string(),
                    decision: "deny".to_string(),
                    reply: format!("Blocked invalid path: {}", e),
                    model_mode: mode,
                    snapshot_id: Some(snap.id),
                    approval_id: None,
                    audit_id: None,
                },
            };
            if let Err(e) = fs::write(&full_path, content.as_bytes()) {
                return AgentRunResult {
                    status: "error".to_string(),
                    action: action.to_string(),
                    risk: risk.as_str().to_string(),
                    decision: "allow".to_string(),
                    reply: format!("Failed to write file: {}", e),
                    model_mode: mode,
                    snapshot_id: Some(snap.id),
                    approval_id: None,
                    audit_id: None,
                };
            }

            let summary = format!(
                "Wrote {} bytes to data/sandbox/{} (snapshot {})",
                content.len(),
                snap.target_path,
                snap.id
            );
            let aud = ctx
                .audit
                .record(action, risk.as_str(), "allowed", Some(snap.id.clone()), &summary)
                .ok();
            let (reply, model_mode) = if ctx.defer_router {
                ctx.pending_router_call = Some((prompt.to_string(), summary.clone()));
                (summary.clone(), ctx.router.mode().to_string())
            } else {
                let router_resp = ctx.router.generate(prompt, &summary);
                (router_resp.reply, router_resp.mode)
            };

            AgentRunResult {
                status: "completed".to_string(),
                action: action.to_string(),
                risk: risk.as_str().to_string(),
                decision: "allow".to_string(),
                reply,
                model_mode,
                snapshot_id: Some(snap.id),
                approval_id: None,
                audit_id: aud.map(|a| a.id),
            }
        }
        ParsedIntent::ReadFile { path } => {
            let reply_text = match path {
                Some(p) => match ctx.snapshots.resolve_sandbox_path(&p) {
                    Ok(resolved) => {
                        let full = resolved.full;
                        match fs::read_to_string(&full) {
                            Ok(contents) => format!("Contents of {}:\n{}", resolved.relative.display(), contents),
                            Err(_) => format!("File '{}' not found in sandbox.", resolved.relative.display()),
                        }
                    }
                    Err(e) => format!("Invalid path: {}", e),
                },
                None => {
                    let mut files = Vec::new();
                    if let Ok(entries) = fs::read_dir(ctx.snapshots.sandbox_dir()) {
                        for e in entries.flatten() {
                            files.push(e.file_name().to_string_lossy().into_owned());
                        }
                    }
                    files.sort();
                    if files.is_empty() {
                        "Sandbox is empty.".to_string()
                    } else {
                        format!("Sandbox files: {}", files.join(", "))
                    }
                }
            };

            let aud = ctx
                .audit
                .record(action, risk.as_str(), "allowed", None, &reply_text)
                .ok();

            AgentRunResult {
                status: "completed".to_string(),
                action: action.to_string(),
                risk: risk.as_str().to_string(),
                decision: "allow".to_string(),
                reply: reply_text,
                model_mode: mode,
                snapshot_id: None,
                approval_id: None,
                audit_id: aud.map(|a| a.id),
            }
        }
        ParsedIntent::MemoryAdd { key, value } => {
            let msg = match ctx.memory.add(&key, &value) {
                Ok(_) => format!("Saved encrypted memory '{}'.", key),
                Err(e) => format!("Failed to save memory: {}", e),
            };
            let aud = ctx
                .audit
                .record(action, risk.as_str(), "allowed", None, &msg)
                .ok();
            AgentRunResult {
                status: "completed".to_string(),
                action: action.to_string(),
                risk: risk.as_str().to_string(),
                decision: "allow".to_string(),
                reply: msg,
                model_mode: mode,
                snapshot_id: None,
                approval_id: None,
                audit_id: aud.map(|a| a.id),
            }
        }
        ParsedIntent::MemorySearch { query } => {
            let matches = ctx.memory.search(&query);
            let msg = if matches.is_empty() {
                format!("No encrypted memory entries matching '{}'.", query)
            } else {
                let items: Vec<String> = matches
                    .iter()
                    .map(|m| format!("{} = {}", m.key, m.value))
                    .collect();
                format!("Memory matches: {}", items.join("; "))
            };
            let aud = ctx
                .audit
                .record(action, risk.as_str(), "allowed", None, &msg)
                .ok();
            AgentRunResult {
                status: "completed".to_string(),
                action: action.to_string(),
                risk: risk.as_str().to_string(),
                decision: "allow".to_string(),
                reply: msg,
                model_mode: mode,
                snapshot_id: None,
                approval_id: None,
                audit_id: aud.map(|a| a.id),
            }
        }
        ParsedIntent::Chat => {
            let (reply, model_mode) = if ctx.defer_router {
                ctx.pending_router_call = Some((prompt.to_string(), String::new()));
                (String::new(), ctx.router.mode().to_string())
            } else {
                let resp = ctx.router.generate(prompt, "");
                (resp.reply, resp.mode)
            };
            let summary = format!("Chat response via {} for prompt '{}'", model_mode, prompt);
            let aud = ctx
                .audit
                .record(action, risk.as_str(), "allowed", None, &summary)
                .ok();
            AgentRunResult {
                status: "completed".to_string(),
                action: action.to_string(),
                risk: risk.as_str().to_string(),
                decision: "allow".to_string(),
                reply,
                model_mode,
                snapshot_id: None,
                approval_id: None,
                audit_id: aud.map(|a| a.id),
            }
        }
        _ => AgentRunResult {
            status: "error".to_string(),
            action: action.to_string(),
            risk: risk.as_str().to_string(),
            decision: "deny".to_string(),
            reply: "Unexpected intent state.".to_string(),
            model_mode: mode,
            snapshot_id: None,
            approval_id: None,
            audit_id: None,
        },
    }
}

pub fn execute_approved(
    action: &str,
    target: &str,
    approved: bool,
    ctx: &mut AgentContext<'_>,
) -> (Option<String>, String) {
    if !approved {
        let msg = format!("Human denied '{}' on '{}'.", action, target);
        let _ = ctx.audit.record(action, "High", "denied_by_human", None, &msg);
        return (None, msg);
    }

    match action {
        "sandbox.delete" => {
            if let Ok(snap) = ctx.snapshots.create_snapshot(target, "sandbox.delete") {
                if let Ok(resolved) = ctx.snapshots.resolve_sandbox_path(target) {
                    let full = resolved.full;
                    let _ = fs::remove_file(full);
                }
                let msg = format!(
                    "Approved & deleted data/sandbox/{} (snapshot {})",
                    target, snap.id
                );
                let _ = ctx
                    .audit
                    .record(action, "High", "approved_and_executed", Some(snap.id.clone()), &msg);
                (Some(snap.id), msg)
            } else {
                let msg = format!("Approved delete of '{}' failed during snapshot.", target);
                let _ = ctx.audit.record(action, "High", "approved_failed", None, &msg);
                (None, msg)
            }
        }
        "system.shell" => {
            let msg = format!(
                "Approved & executed simulated sandboxed shell command '{}': [simulated ok: uid=1000(aibox) sandbox=isolated]",
                target
            );
            let _ = ctx
                .audit
                .record(action, "High", "approved_and_executed", None, &msg);
            (None, msg)
        }
        "network.egress" => {
            let msg = format!(
                "Approved & executed simulated outbound check to '{}': [simulated 200 OK]",
                target
            );
            let _ = ctx
                .audit
                .record(action, "High", "approved_and_executed", None, &msg);
            (None, msg)
        }
        _ => {
            let msg = format!("Approved & executed '{}' on '{}'.", action, target);
            let _ = ctx
                .audit
                .record(action, "High", "approved_and_executed", None, &msg);
            (None, msg)
        }
    }
}

fn parse_intent(prompt: &str) -> ParsedIntent {
    let lower = prompt.to_lowercase();

    // 1. High-risk shell / network / delete
    if lower.contains("shell")
        || lower.contains("exec ")
        || lower.contains("run command")
        || lower.contains("uname")
        || lower.contains("whoami")
        || lower.contains("sudo")
    {
        return ParsedIntent::ShellCommand {
            cmd: prompt.to_string(),
        };
    }

    if lower.contains("curl ")
        || lower.contains("wget ")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("network")
    {
        return ParsedIntent::NetworkRequest {
            url: prompt.to_string(),
        };
    }

    if lower.starts_with("delete ") || lower.starts_with("remove ") || lower.starts_with("rm ") {
        let target = prompt
            .split_whitespace()
            .nth(1)
            .unwrap_or("note.txt")
            .to_string();
        return ParsedIntent::DeleteFile { path: target };
    }

    // 2. Write file in sandbox
    if lower.contains("write ")
        || lower.contains("create file")
        || lower.contains("save file")
        || lower.contains("save note")
    {
        let (path, content) = extract_write_target_and_content(prompt);
        return ParsedIntent::WriteFile { path, content };
    }

    // 3. Read / list sandbox files
    if lower.starts_with("list files") || lower == "ls" || lower.contains("ls sandbox") {
        return ParsedIntent::ReadFile { path: None };
    }
    if lower.starts_with("read ") || lower.starts_with("cat ") {
        let target = prompt
            .split_whitespace()
            .nth(1)
            .unwrap_or("note.txt")
            .to_string();
        return ParsedIntent::ReadFile { path: Some(target) };
    }

    // 4. Encrypted memory
    if lower.starts_with("remember ") {
        let rest = prompt[9..].trim();
        if let Some((k, v)) = rest.split_once('=') {
            return ParsedIntent::MemoryAdd {
                key: k.trim().to_string(),
                value: v.trim().to_string(),
            };
        }
        if let Some((k, v)) = rest.split_once(' ') {
            return ParsedIntent::MemoryAdd {
                key: k.trim().to_string(),
                value: v.trim().to_string(),
            };
        }
        return ParsedIntent::MemoryAdd {
            key: "note".to_string(),
            value: rest.to_string(),
        };
    }

    if lower.starts_with("recall") || lower.starts_with("memory ") {
        let query = prompt
            .split_once(' ')
            .map(|(_, q)| q.trim().to_string())
            .unwrap_or_default();
        return ParsedIntent::MemorySearch { query };
    }

    ParsedIntent::Chat
}

fn extract_write_target_and_content(prompt: &str) -> (String, String) {
    // Support formats like:
    // "write note.txt: hello world"
    // "write note hello.txt: hello world"
    // "write note" -> note.txt with default content
    if let Some((left, right)) = prompt.split_once(':') {
        let candidate = left
            .split_whitespace()
            .last()
            .unwrap_or("note.txt")
            .trim_matches('"')
            .trim_matches('\'');
        let filename = if candidate.contains('.') {
            candidate.to_string()
        } else {
            "note.txt".to_string()
        };
        let content = right.trim();
        let final_content = if content.is_empty() {
            format!("Created via AI Box prompt: {}", prompt)
        } else {
            content.to_string()
        };
        return (filename, final_content);
    }

    let words: Vec<&str> = prompt.split_whitespace().collect();
    for w in &words {
        if w.contains('.') && !w.starts_with('.') {
            let clean = w.trim_matches(|c: char| c == ',' || c == '"' || c == '\'');
            return (
                clean.to_string(),
                format!("Created via AI Box prompt: {}", prompt),
            );
        }
    }

    (
        "note.txt".to_string(),
        format!("Created via AI Box prompt: {}", prompt),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::now_unix_secs;

    #[test]
    fn test_agent_safe_write_high_risk_approval_and_escape_deny() {
        let dir = std::env::temp_dir().join(format!("aibox_agent_test_{}", now_unix_secs()));
        let _ = fs::remove_dir_all(&dir);

        let mut policy = PolicyFirewall::new();
        let mut audit = AuditLog::new(&dir).unwrap();
        let mut snapshots = SnapshotManager::new(&dir).unwrap();
        let mut memory = MemoryStore::new(&dir).unwrap();
        let router = ModelRouter::new();

        let mut ctx = AgentContext {
            policy: &mut policy,
            audit: &mut audit,
            snapshots: &mut snapshots,
            memory: &mut memory,
            router: &router,
            defer_router: false,
            pending_router_call: None,
        };

        // 1. Safe write -> creates snapshot + writes file + audits
        let res1 = run_prompt("write note.txt: hello sandbox", &mut ctx);
        assert_eq!(res1.status, "completed");
        assert!(res1.snapshot_id.is_some());
        assert_eq!(
            fs::read_to_string(ctx.snapshots.sandbox_dir().join("note.txt")).unwrap(),
            "hello sandbox"
        );

        // 2. High-risk shell -> pauses for approval
        let res2 = run_prompt("run shell check uname -a", &mut ctx);
        assert_eq!(res2.status, "pending_approval");
        assert!(res2.approval_id.is_some());

        // 3. Path traversal -> denied
        let res3 = run_prompt("read ../etc/passwd", &mut ctx);
        assert_eq!(res3.status, "denied");

        let _ = fs::remove_dir_all(&dir);
    }
}
