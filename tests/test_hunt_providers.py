"""crt.sh grouping, without any network call."""

import sys

from cti_team._lib.providers import crtsh


def test_crtsh_groups_names_and_ignores_other_domains():
    rows = [
        {"name_value": "a.example.com\n*.example.com", "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
         "not_before": "2026-01-02T00:00:00", "not_after": "2026-04-02T00:00:00"},
        {"name_value": "A.example.com\nother.org\nmail@example.com", "issuer_name": 'O="ZeroSSL"',
         "not_before": "2025-06-01T00:00:00", "not_after": "2025-09-01T00:00:00"},
    ]
    result = crtsh.summarize(rows, "example.com")
    names = {entry["name"]: entry for entry in result["names"]}
    assert set(names) == {"a.example.com", "*.example.com"}
    assert names["a.example.com"]["certificates"] == 2
    assert names["a.example.com"]["first_not_before"] == "2025-06-01T00:00:00"
    assert names["a.example.com"]["issuers"] == ["Let's Encrypt", "ZeroSSL"]
    assert names["*.example.com"]["wildcard"] is True


def test_crtsh_refuses_what_is_not_a_domain(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["x", "--domain", "http://example.com/a?b"])
    assert crtsh.main() == 2

