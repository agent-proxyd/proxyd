#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proxyd_core::{AgentConfig, ApprovalConfig, Config, NotificationConfig};

#[test]
fn config_parses_approval_listener_and_notifiers() {
    let raw = r#"{
        "approval": {
            "listen": "127.0.0.1:8472",
            "public_url": "https://proxyd-approval.example",
            "timeout_seconds": 300,
            "notification": {
                "primary": "ntfy",
                "fallback": "webhook",
                "ntfy": {
                    "url": "https://ntfy.example",
                    "topic": "proxyd-approvals",
                    "token_file": "/run/secrets/ntfy.token",
                    "priority": 4
                },
                "webhook": {
                    "url": "https://bridge.example/approval",
                    "token_file": "/run/secrets/webhook.token"
                }
            }
        }
    }"#;
    let cfg: Config = serde_json::from_str(raw).unwrap();
    assert_eq!(cfg.approval.listen, "127.0.0.1:8472");
    assert_eq!(cfg.approval.public_url, "https://proxyd-approval.example");
    assert_eq!(cfg.approval.effective_timeout_seconds(), 300);
    assert_eq!(cfg.approval.notification.primary, "ntfy");
    assert_eq!(cfg.approval.notification.fallback, "webhook");
    assert_eq!(cfg.approval.notification.ntfy.topic, "proxyd-approvals");
    assert_eq!(cfg.approval.notification.ntfy.priority, 4);
    assert_eq!(
        cfg.approval.notification.webhook.url,
        "https://bridge.example/approval"
    );
}

#[test]
fn approval_defaults_are_bounded() {
    let approval = ApprovalConfig::default();
    assert_eq!(approval.effective_timeout_seconds(), 300);
    let notification = NotificationConfig::default();
    assert!(notification.primary.is_empty());
    assert!(notification.fallback.is_empty());
}

#[test]
fn config_rejects_unknown_approval_field() {
    let raw = r#"{"approval":{"listen":"127.0.0.1:8472","extra":true}}"#;
    assert!(serde_json::from_str::<Config>(raw).is_err());
}

#[test]
fn config_parses_named_tiers_and_agent_tier() {
    let raw = r#"{
        "default_tier": "remote",
        "tiers": {
            "local": {
                "purpose": "Proxy-owned approval for low-risk actions",
                "approval": "local"
            },
            "remote": {
                "purpose": "External policy approval for secrets",
                "approval": "openbao",
                "credential": "openbao",
                "settings": {
                    "openbao": {"bao_addr": "https://bao.example:8200"}
                }
            }
        },
        "agents": [{
            "name": "bot-a",
            "enrollment_token_file": "/run/secrets/bot-a.token",
            "approval_tier": "remote"
        }]
    }"#;
    let cfg: Config = serde_json::from_str(raw).unwrap();
    assert_eq!(cfg.effective_default_tier(), "remote");
    assert_eq!(
        cfg.tiers["local"].purpose,
        "Proxy-owned approval for low-risk actions"
    );
    assert_eq!(cfg.tiers["local"].approval, "local");
    assert!(cfg.tiers["local"].credential.is_empty());
    assert_eq!(cfg.tiers["remote"].credential, "openbao");
    assert!(cfg.tiers["remote"].settings.contains_key("openbao"));
    assert_eq!(cfg.agents[0].approval_tier, "remote");
    assert_eq!(cfg.agents[0].effective_approval_tier(&cfg), "remote");
}

#[test]
fn config_defaults_tier_selection_to_local() {
    let cfg = Config::default();
    assert_eq!(cfg.effective_default_tier(), "local");
    let agent = AgentConfig::default();
    assert_eq!(agent.effective_approval_tier(&cfg), "local");
    let cfg = Config {
        default_tier: "remote".to_string(),
        ..Config::default()
    };
    assert_eq!(agent.effective_approval_tier(&cfg), "remote");
}

#[test]
fn config_rejects_legacy_providers_section() {
    let raw = r#"{"providers":{"approval":"openbao","credential":"openbao"}}"#;
    assert!(serde_json::from_str::<Config>(raw).is_err());
}

#[test]
fn config_rejects_unknown_tier_field() {
    let raw = r#"{"tiers":{"local":{"purpose":"p","approval":"local","extra":true}}}"#;
    assert!(serde_json::from_str::<Config>(raw).is_err());
}
