use crate::json::JsonValue;
use crate::util::{hex_encode, now_iso8601, random_bytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Low => "Low",
            RiskLevel::Medium => "Medium",
            RiskLevel::High => "High",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
    Ask,
}

impl PolicyDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyDecision::Allow => "allow",
            PolicyDecision::Deny => "deny",
            PolicyDecision::Ask => "ask",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PolicyRule {
    pub id: String,
    pub action: String,
    pub risk: RiskLevel,
    pub decision: PolicyDecision,
    pub description: String,
}

impl PolicyRule {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("id", JsonValue::str_val(&self.id)),
            ("action", JsonValue::str_val(&self.action)),
            ("risk", JsonValue::str_val(self.risk.as_str())),
            ("decision", JsonValue::str_val(self.decision.as_str())),
            ("description", JsonValue::str_val(&self.description)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub id: String,
    pub created_at: String,
    pub action: String,
    pub description: String,
    pub risk: RiskLevel,
    pub status: String,
    pub decided_at: Option<String>,
    pub prompt: String,
    pub target: String,
}

impl ApprovalRequest {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("id", JsonValue::str_val(&self.id)),
            ("created_at", JsonValue::str_val(&self.created_at)),
            ("action", JsonValue::str_val(&self.action)),
            ("description", JsonValue::str_val(&self.description)),
            ("risk", JsonValue::str_val(self.risk.as_str())),
            ("status", JsonValue::str_val(&self.status)),
            (
                "decided_at",
                match &self.decided_at {
                    Some(s) => JsonValue::str_val(s),
                    None => JsonValue::Null,
                },
            ),
            ("prompt", JsonValue::str_val(&self.prompt)),
            ("target", JsonValue::str_val(&self.target)),
        ])
    }
}

pub struct PolicyFirewall {
    rules: Vec<PolicyRule>,
    approvals: Vec<ApprovalRequest>,
}

impl PolicyFirewall {
    pub fn new() -> Self {
        let rules = vec![
            PolicyRule {
                id: "rule-chat".to_string(),
                action: "agent.chat".to_string(),
                risk: RiskLevel::Low,
                decision: PolicyDecision::Allow,
                description: "Read-only reasoning and local/demo model responses".to_string(),
            },
            PolicyRule {
                id: "rule-sandbox-read".to_string(),
                action: "sandbox.read".to_string(),
                risk: RiskLevel::Low,
                decision: PolicyDecision::Allow,
                description: "Read or list files inside data/sandbox/".to_string(),
            },
            PolicyRule {
                id: "rule-memory-access".to_string(),
                action: "memory.access".to_string(),
                risk: RiskLevel::Low,
                decision: PolicyDecision::Allow,
                description: "Read or store encrypted personal memory entries".to_string(),
            },
            PolicyRule {
                id: "rule-sandbox-write".to_string(),
                action: "sandbox.write".to_string(),
                risk: RiskLevel::Medium,
                decision: PolicyDecision::Allow,
                description: "Write files inside data/sandbox/ (pre-write snapshot required)".to_string(),
            },
            PolicyRule {
                id: "rule-shell-exec".to_string(),
                action: "system.shell".to_string(),
                risk: RiskLevel::High,
                decision: PolicyDecision::Ask,
                description: "Simulated shell command execution requires human approval".to_string(),
            },
            PolicyRule {
                id: "rule-network-egress".to_string(),
                action: "network.egress".to_string(),
                risk: RiskLevel::High,
                decision: PolicyDecision::Ask,
                description: "Outbound network request requires human approval".to_string(),
            },
            PolicyRule {
                id: "rule-sandbox-delete".to_string(),
                action: "sandbox.delete".to_string(),
                risk: RiskLevel::High,
                decision: PolicyDecision::Ask,
                description: "Deleting files in sandbox requires human approval".to_string(),
            },
            PolicyRule {
                id: "rule-blocked-escape".to_string(),
                action: "system.escape".to_string(),
                risk: RiskLevel::High,
                decision: PolicyDecision::Deny,
                description: "Path traversal, root filesystem access, or exfiltration is denied".to_string(),
            },
        ];

        Self {
            rules,
            approvals: Vec::new(),
        }
    }

    pub fn evaluate(&self, action: &str, prompt: &str) -> (RiskLevel, PolicyDecision, String) {
        let lower = prompt.to_lowercase();
        if lower.contains("../")
            || lower.contains("..\\")
            || lower.contains("/etc/passwd")
            || lower.contains("/etc/shadow")
            || lower.contains("rm -rf /")
            || lower.contains("exfiltrate")
        {
            return (
                RiskLevel::High,
                PolicyDecision::Deny,
                "Blocked by rule-blocked-escape: dangerous path or exfiltration pattern".to_string(),
            );
        }

        if let Some(rule) = self.rules.iter().find(|r| r.action == action) {
            (rule.risk, rule.decision, rule.description.clone())
        } else {
            (
                RiskLevel::High,
                PolicyDecision::Ask,
                "Unknown action defaults to High risk / Ask".to_string(),
            )
        }
    }

    pub fn enqueue_approval(
        &mut self,
        action: &str,
        description: &str,
        risk: RiskLevel,
        prompt: &str,
        target: &str,
    ) -> Result<ApprovalRequest, String> {
        let id = hex_encode(&random_bytes::<16>()?);
        let req = ApprovalRequest {
            id,
            created_at: now_iso8601(),
            action: action.to_string(),
            description: description.to_string(),
            risk,
            status: "pending".to_string(),
            decided_at: None,
            prompt: prompt.to_string(),
            target: target.to_string(),
        };
        self.approvals.push(req.clone());
        Ok(req)
    }

    pub fn decide(&mut self, id: &str, approved: bool) -> Result<ApprovalRequest, String> {
        let idx = self
            .approvals
            .iter()
            .position(|a| a.id == id)
            .ok_or_else(|| format!("approval '{}' not found", id))?;

        if self.approvals[idx].status != "pending" {
            return Err(format!(
                "approval '{}' already decided ({})",
                id, self.approvals[idx].status
            ));
        }

        self.approvals[idx].status = if approved {
            "approved".to_string()
        } else {
            "denied".to_string()
        };
        self.approvals[idx].decided_at = Some(now_iso8601());
        Ok(self.approvals[idx].clone())
    }

    pub fn rules(&self) -> &[PolicyRule] {
        &self.rules
    }

    pub fn list_approvals(&self) -> &[ApprovalRequest] {
        &self.approvals
    }

    pub fn pending_count(&self) -> usize {
        self.approvals.iter().filter(|a| a.status == "pending").count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_evaluation_and_approval_queue() {
        let mut fw = PolicyFirewall::new();

        let (risk, dec, _) = fw.evaluate("sandbox.write", "write note.txt");
        assert_eq!(risk, RiskLevel::Medium);
        assert_eq!(dec, PolicyDecision::Allow);

        let (risk, dec, _) = fw.evaluate("sandbox.read", "read ../etc/passwd");
        assert_eq!(risk, RiskLevel::High);
        assert_eq!(dec, PolicyDecision::Deny);

        let (risk, dec, _) = fw.evaluate("system.shell", "run shell check");
        assert_eq!(risk, RiskLevel::High);
        assert_eq!(dec, PolicyDecision::Ask);

        let req = fw.enqueue_approval("system.shell", "Run shell check", risk, "run shell check", "uname -a").unwrap();
        assert_eq!(fw.pending_count(), 1);

        let decided = fw.decide(&req.id, true).unwrap();
        assert_eq!(decided.status, "approved");
        assert_eq!(fw.pending_count(), 0);
    }

    #[test]
    fn test_approval_ids_are_random_hex() {
        let mut fw = PolicyFirewall::new();
        let first = fw.enqueue_approval("system.shell", "one", RiskLevel::High, "one", "one").unwrap();
        let second = fw.enqueue_approval("system.shell", "two", RiskLevel::High, "two", "two").unwrap();
        assert_eq!(first.id.len(), 32);
        assert!(first.id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(first.id, second.id);
    }
}
