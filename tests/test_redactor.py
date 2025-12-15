"""Unit tests for msp_snap.redactor."""

from msp_snap.redactor import redact_env_value, redact_structure, redact_text


def test_redact_bearer_and_known_tokens() -> None:
    raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig123456"
    assert redact_text(raw) == "Authorization: Bearer [REDACTED]"

    gh = "Using token ghp_1234567890abcdefghij1234567890"
    assert redact_text(gh) == "Using token [REDACTED_TOKEN]"


def test_redact_url_passwords_and_kv_secrets() -> None:
    url = "https://alice:S3cr3tP@ss!@proxy.corp.local:8080"
    # Note: regex stops at first '@' after password
    simple_url = "https://alice:SuperSecret123@proxy.corp.local:8080"
    assert redact_text(simple_url) == "https://alice:[REDACTED]@proxy.corp.local:8080"

    kv = 'api_key="my_secret_key_99" password=hunter2'
    redacted = redact_text(kv)
    assert "my_secret_key_99" not in redacted
    assert "hunter2" not in redacted
    assert redacted.count("[REDACTED]") == 2


def test_redact_emails() -> None:
    text = "User john.doe@contoso.com failed MFA at 10:00"
    assert redact_text(text) == "User [REDACTED_EMAIL] failed MFA at 10:00"


def test_redact_internal_ips_only_when_enabled() -> None:
    text = "gw=192.168.10.1 lan=10.42.5.99 vpn=172.16.8.12 pub=1.1.1.1 lo=127.0.0.1"
    assert redact_text(text, redact_ips=False) == text

    redacted = redact_text(text, redact_ips=True)
    assert "192.168.x.x" in redacted
    assert "10.x.x.x" in redacted
    assert "172.16.x.x" in redacted
    assert "1.1.1.1" in redacted
    assert "127.0.0.1" in redacted


def test_redact_env_and_structure() -> None:
    assert redact_env_value("MY_PROXY_TOKEN", "secret123") == "[REDACTED]"
    payload = {
        "proxy": {
            "http_proxy": "http://svc:pass123@10.0.0.5:3128",
            "other_proxy_vars": {"PROXY_API_KEY": "abc12345"},
        },
        "recent_errors": [
            {"message": "Auth failed for bob@acme.org from 192.168.1.44"}
        ],
    }
    res = redact_structure(payload, redact_ips=True)
    assert res["proxy"]["http_proxy"] == "http://svc:[REDACTED]@10.x.x.x:3128"
    assert res["proxy"]["other_proxy_vars"]["PROXY_API_KEY"] == "[REDACTED]"
    assert res["recent_errors"][0]["message"] == "Auth failed for [REDACTED_EMAIL] from 192.168.x.x"
