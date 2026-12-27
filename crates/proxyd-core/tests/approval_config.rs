#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proxyd_core::{ApprovalConfig, Config, NotificationConfig};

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
