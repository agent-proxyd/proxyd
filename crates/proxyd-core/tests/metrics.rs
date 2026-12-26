#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proxyd_core::metrics::MetricsRegistry;
use proxyd_core::Config;

#[test]
fn registry_renders_prometheus_text_with_escaped_labels() {
    let mut registry = MetricsRegistry::new();
    let requests = registry.counter_vec(
        "proxyd_test_requests_total",
        "Test requests.",
        &["method", "outcome"],
    );
    requests.inc(&["get", "ok"]);
    requests.inc(&["get", "ok"]);
    requests.inc(&["bad\"line\n", "slash\\value"]);
    let expired = registry.counter_vec("proxyd_test_expired_total", "Expired handles.", &[]);
    expired.inc_by(&[], 3);
    let build = registry.gauge_vec("proxyd_test_build_info", "Build info.", &["version"]);
    build.set(&["0.0.1-alpha.0"], 1.0);

    let expected = concat!(
        "# HELP proxyd_test_requests_total Test requests.\n",
        "# TYPE proxyd_test_requests_total counter\n",
        "proxyd_test_requests_total{method=\"bad\\\"line\\n\",outcome=\"slash\\\\value\"} 1\n",
        "proxyd_test_requests_total{method=\"get\",outcome=\"ok\"} 2\n",
        "# HELP proxyd_test_expired_total Expired handles.\n",
        "# TYPE proxyd_test_expired_total counter\n",
        "proxyd_test_expired_total 3\n",
        "# HELP proxyd_test_build_info Build info.\n",
        "# TYPE proxyd_test_build_info gauge\n",
        "proxyd_test_build_info{version=\"0.0.1-alpha.0\"} 1\n",
    );
    assert_eq!(registry.render(), expected);
}

#[test]
fn wrong_label_count_does_not_add_a_sample() {
    let mut registry = MetricsRegistry::new();
    let counter = registry.counter_vec("proxyd_test_bad_total", "Bad labels.", &["a", "b"]);
    counter.inc(&["only-one"]);
    counter.inc(&["one", "two", "three"]);

    let expected = concat!(
        "# HELP proxyd_test_bad_total Bad labels.\n",
        "# TYPE proxyd_test_bad_total counter\n",
    );
    assert_eq!(registry.render(), expected);
}

#[test]
fn config_metrics_listen_is_loopback_by_default() {
    assert_eq!(
        Config::default().effective_metrics_listen(),
        "127.0.0.1:9091"
    );
    let cfg: Config = serde_json::from_str(r#"{"metrics_listen":"0.0.0.0:9191"}"#).unwrap();
    assert_eq!(cfg.effective_metrics_listen(), "0.0.0.0:9191");
}
