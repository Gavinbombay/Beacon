use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteExposure {
    #[default]
    Lan,
    Public,
}

impl SiteExposure {
    pub fn as_str(&self) -> &'static str {
        match self {
            SiteExposure::Lan => "lan",
            SiteExposure::Public => "public",
        }
    }

    pub fn from_db(s: &str) -> Self {
        if s.trim().eq_ignore_ascii_case("public") {
            SiteExposure::Public
        } else {
            SiteExposure::Lan
        }
    }
}

pub const MAX_MCP_TOOL_RESULT_BYTES: usize = 8 * 1024 * 1024;
pub const WEB_SAFE_DEFAULT_TOOL_RESULT_BYTES: usize = 65536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPublishConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_mcp_path")]
    pub path: String,
    #[serde(default = "default_true")]
    pub require_oauth: bool,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    #[serde(default)]
    pub upstream_bearer_env: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub default_tool_args: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    pub max_tool_result_bytes: Option<usize>,
}

fn default_mcp_path() -> String {
    "/mcp".to_string()
}

impl Default for McpPublishConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: default_mcp_path(),
            require_oauth: true,
            allowed_tools: None,
            upstream_bearer_env: None,
            profile: None,
            default_tool_args: None,
            max_tool_result_bytes: None,
        }
    }
}

impl McpPublishConfig {
    pub fn validate(&self, exposure: SiteExposure) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if exposure == SiteExposure::Public {
            anyhow::ensure!(
                self.require_oauth,
                "public MCP sites must have require_oauth enabled"
            );
        }
        anyhow::ensure!(
            self.path.starts_with('/')
                && !self.path.contains("..")
                && !self.path.contains('\\')
                && !self
                    .path
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control()),
            "mcp.path must start with '/' and must not contain '..', '\\', or whitespace"
        );
        if let Some(env_var) = &self.upstream_bearer_env {
            const PREFIX: &str = "BEACON_MCP_UPSTREAM_";
            anyhow::ensure!(
                env_var.starts_with(PREFIX)
                    && env_var.len() > PREFIX.len()
                    && env_var
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
                "mcp.upstream_bearer_env must start with BEACON_MCP_UPSTREAM_ and contain only [A-Z0-9_]"
            );
        }
        if let Some(tools) = &self.allowed_tools {
            anyhow::ensure!(
                tools.iter().all(|t| !t.trim().is_empty()),
                "mcp.allowed_tools must not contain empty tool names"
            );
        }
        if let Some(profile) = &self.profile {
            anyhow::ensure!(
                matches!(profile.as_str(), "web_safe" | "full"),
                "mcp.profile must be 'web_safe' or 'full'"
            );
        }
        if let Some(defaults) = &self.default_tool_args {
            for (tool, args) in defaults {
                anyhow::ensure!(
                    !tool.trim().is_empty(),
                    "mcp.default_tool_args keys must not be empty"
                );
                anyhow::ensure!(
                    args.is_object(),
                    "mcp.default_tool_args values must be JSON objects"
                );
            }
        }
        if let Some(cap) = self.max_tool_result_bytes {
            anyhow::ensure!(
                (1024..=MAX_MCP_TOOL_RESULT_BYTES).contains(&cap),
                "mcp.max_tool_result_bytes must be between 1024 and {}",
                MAX_MCP_TOOL_RESULT_BYTES
            );
        }
        Ok(())
    }

    pub fn effective_max_tool_result_bytes(&self) -> Option<usize> {
        if let Some(cap) = self.max_tool_result_bytes {
            return Some(cap);
        }
        if self.profile.as_deref() == Some("web_safe") {
            return Some(WEB_SAFE_DEFAULT_TOOL_RESULT_BYTES);
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedOAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedRefreshToken {
    pub token_hash: Vec<u8>,
    pub family_id: Vec<u8>,
    pub subject: String,
    pub client_id: String,
    pub resource: String,
    pub scope: String,
    pub exp: u64,
    pub revoked: bool,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Site {
    pub id: Uuid,
    pub domain: String,
    pub subdomain: String,
    pub handler_type: String,
    pub handler_config: serde_json::Value,
    pub tls_enabled: bool,
    pub status: String,
    #[serde(default)]
    pub exposure: SiteExposure,
    #[serde(default)]
    pub mcp: Option<McpPublishConfig>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Site {
    pub fn full_domain(&self) -> String {
        let sub = self.subdomain.trim();
        if sub.is_empty() || sub == "@" || sub == "_" {
            self.domain.clone()
        } else {
            format!("{}.{}", sub, self.domain)
        }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.full_domain())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub id: Uuid,
    pub domain: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub issuer: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLog {
    pub id: Uuid,
    pub action: String,
    pub entity_type: String,
    pub entity_id: Option<Uuid>,
    pub details: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployRequest {
    pub subdomain: String,
    pub domain: String,
    pub handler: crate::config::HandlerConfig,
    #[serde(default)]
    pub auto_dns: bool,
    #[serde(default = "default_true")]
    pub auto_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployResult {
    pub site_id: Uuid,
    pub url: String,
    pub dns_created: bool,
    pub tls_status: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneShotDeployRequest {
    pub subdomain: String,
    pub domain: String,
    pub handler_type: String,
    pub handler_config: serde_json::Value,
    #[serde(default = "default_true")]
    pub tls_enabled: bool,
    #[serde(default = "default_max_retries")]
    pub max_retries: u8,
    #[serde(default = "default_step_timeout_ms")]
    pub step_timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationStep {
    pub name: String,
    pub status: String,
    pub attempt: u8,
    pub message: String,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneShotDeployResult {
    pub operation_id: Uuid,
    pub status: String,
    pub site_id: Option<Uuid>,
    pub url: Option<String>,
    pub dns_changed: bool,
    pub tls_status: String,
    pub rolled_back: bool,
    pub error: Option<String>,
    pub steps: Vec<OperationStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationRecord {
    pub id: Uuid,
    pub op_type: String,
    pub status: String,
    pub request: serde_json::Value,
    pub result: serde_json::Value,
    pub error: Option<String>,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

fn default_true() -> bool {
    true
}

fn default_max_retries() -> u8 {
    3
}

fn default_step_timeout_ms() -> u64 {
    15000
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(sub: &str) -> Site {
        Site {
            id: Uuid::nil(),
            domain: "example.com".into(),
            subdomain: sub.into(),
            handler_type: "redirect".into(),
            handler_config: serde_json::json!({}),
            tls_enabled: true,
            status: "active".into(),
            exposure: SiteExposure::Lan,
            mcp: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn full_domain_apex_encodings() {
        assert_eq!(site("").full_domain(), "example.com");
        assert_eq!(site("@").full_domain(), "example.com");
        assert_eq!(site("_").full_domain(), "example.com");
        assert_eq!(site(" app ").full_domain(), "app.example.com");
        assert_eq!(site("").url(), "https://example.com");
    }

    #[test]
    fn site_exposure_defaults_and_fails_closed() {
        assert_eq!(SiteExposure::default(), SiteExposure::Lan);
        assert_eq!(SiteExposure::from_db("public"), SiteExposure::Public);
        assert_eq!(SiteExposure::from_db("PUBLIC"), SiteExposure::Public);
        assert_eq!(SiteExposure::from_db("lan"), SiteExposure::Lan);
        assert_eq!(SiteExposure::from_db("unknown"), SiteExposure::Lan);
        assert_eq!(SiteExposure::from_db(""), SiteExposure::Lan);
    }

    #[test]
    fn mcp_publish_config_validation() {
        let mut cfg = McpPublishConfig {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(cfg.path, "/mcp");
        assert!(cfg.require_oauth);
        assert!(cfg.validate(SiteExposure::Public).is_ok());

        cfg.require_oauth = false;
        assert!(cfg.validate(SiteExposure::Public).is_err());
        assert!(cfg.validate(SiteExposure::Lan).is_ok());

        cfg.require_oauth = true;
        for bad_path in ["mcp", "/../mcp", "/mcp\\x", "/mcp bad"] {
            cfg.path = bad_path.to_string();
            assert!(cfg.validate(SiteExposure::Public).is_err(), "{bad_path}");
        }
        cfg.path = "/mcp".to_string();

        for bad_env in [
            "OPENAI_API_KEY",
            "BEACON_MCP_UPSTREAM_",
            "BEACON_MCP_UPSTREAM_lower",
            "BEACON_MCP_UPSTREAM_A-B",
        ] {
            cfg.upstream_bearer_env = Some(bad_env.to_string());
            assert!(cfg.validate(SiteExposure::Public).is_err(), "{bad_env}");
        }
        cfg.upstream_bearer_env = Some("BEACON_MCP_UPSTREAM_STREAMLINE".to_string());
        assert!(cfg.validate(SiteExposure::Public).is_ok());
    }

    #[test]
    fn mcp_web_safe_profile_defaults_and_validation() {
        let mut cfg = McpPublishConfig {
            enabled: true,
            profile: Some("web_safe".into()),
            ..Default::default()
        };
        assert!(cfg.validate(SiteExposure::Public).is_ok());
        assert_eq!(cfg.effective_max_tool_result_bytes(), Some(65536));

        cfg.max_tool_result_bytes = Some(32768);
        assert!(cfg.validate(SiteExposure::Public).is_ok());
        assert_eq!(cfg.effective_max_tool_result_bytes(), Some(32768));

        cfg.max_tool_result_bytes = Some(512);
        assert!(cfg.validate(SiteExposure::Public).is_err());
        cfg.max_tool_result_bytes = Some(MAX_MCP_TOOL_RESULT_BYTES + 1);
        assert!(cfg.validate(SiteExposure::Public).is_err());
        cfg.max_tool_result_bytes = None;

        cfg.profile = Some("invalid".into());
        assert!(cfg.validate(SiteExposure::Public).is_err());
        cfg.profile = Some("full".into());
        assert!(cfg.validate(SiteExposure::Public).is_ok());
        assert_eq!(cfg.effective_max_tool_result_bytes(), None);

        let mut bad_args = BTreeMap::new();
        bad_args.insert("bootstrap".into(), serde_json::json!(["not_an_object"]));
        cfg.default_tool_args = Some(bad_args);
        assert!(cfg.validate(SiteExposure::Public).is_err());

        let mut ok_args = BTreeMap::new();
        ok_args.insert("bootstrap".into(), serde_json::json!({"slim": true}));
        cfg.default_tool_args = Some(ok_args);
        assert!(cfg.validate(SiteExposure::Public).is_ok());
    }
}
