#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::json;

use proxyd_provider_openbao::{OpenBaoConfig, OpenBaoProvider};

#[test]
fn openbao_config_parses_and_validates_settings() {
    let cfg = OpenBaoConfig::from_value(&json!({
        "bao_addr": "https://bao.mesh.example:8200"
    }))
    .unwrap();
    assert_eq!(cfg.effective_mount(), "auth/approval");
    assert!(cfg.validate().is_ok());

    let cfg = OpenBaoConfig::from_value(&json!({
        "bao_addr": "http://127.0.0.1:8200",
        "mount": "/custom/"
    }))
    .unwrap();
    assert_eq!(cfg.effective_mount(), "custom");
    assert!(cfg.validate().is_ok());

    let cfg = OpenBaoConfig::from_value(&json!({
        "bao_addr": "http://proxyd-auditor:8080",
        "allow_http": true
    }))
    .unwrap();
    assert!(cfg.validate().is_ok());

    for bad in [
        json!({"bao_addr": "http://10.0.0.1:8200"}),
        json!({"bao_addr": "http://proxyd-auditor:8080"}),
        json!({"bao_addr": "ftp://bao.example"}),
        json!({"bao_addr": "not a url"}),
        json!({"bao_addr": "https://user@bao.example"}),
    ] {
        let cfg = OpenBaoConfig::from_value(&bad).unwrap();
        assert!(cfg.validate().is_err(), "accepted {bad}");
    }

    assert!(OpenBaoConfig::from_value(&json!({"extra": true})).is_err());
    let missing_ca = json!({
        "bao_addr": "https://bao.mesh.example:8200",
        "ca_cert_file": "/no/such/proxyd-ca.pem"
    });
    assert!(OpenBaoConfig::from_value(&missing_ca)
        .unwrap()
        .validate()
        .is_err());
}

#[test]
fn openbao_provider_requires_valid_settings() {
    assert!(OpenBaoProvider::from_settings(None).is_err());
    let bad = json!({"bao_addr": "ftp://bao.example"});
    assert!(OpenBaoProvider::from_settings(Some(&bad)).is_err());
    let good = json!({"bao_addr": "https://bao.mesh.example:8200"});
    assert!(OpenBaoProvider::from_settings(Some(&good)).is_ok());
}
