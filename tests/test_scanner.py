from pathlib import Path

from config_audit_kit.models import ScanOptions
from config_audit_kit.rules import load_rules
from config_audit_kit.scanner import scan_path


def test_scan_finds_expected_risks(tmp_path):
    (tmp_path / ".env").write_text("DEBUG=true\nSECRET_KEY=changeme\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM alpine\nEXPOSE 22 8080\n", encoding="utf-8")
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "ci.yml").write_text(
        "on:\n  pull_request_target:\npermissions: write-all\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )

    report = scan_path(tmp_path, load_rules(), ScanOptions())
    rule_ids = {finding["rule_id"] for finding in report["findings"]}

    assert "required-key" in rule_ids
    assert "dangerous-default" in rule_ids
    assert "docker-exposed-port" in rule_ids
    assert "github-actions-permissions" in rule_ids
    assert "github-actions-pull-request-target" in rule_ids
    assert "github-actions-unpinned-action" in rule_ids
    assert report["summary"]["files_scanned"] == 3


def test_required_key_cli_override(tmp_path):
    (tmp_path / "config.json").write_text('{"DATABASE_URL": "sqlite://"}', encoding="utf-8")
    report = scan_path(tmp_path, load_rules(), ScanOptions(required_keys=("MISSING_KEY",)))
    assert report["findings"][0]["rule_id"] == "required-key"
    assert "MISSING_KEY" in report["findings"][0]["message"]


def test_invalid_json_is_reported_without_stopping(tmp_path):
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    (tmp_path / ".env").write_text("DATABASE_URL=x\nSECRET_KEY=y\n", encoding="utf-8")
    report = scan_path(tmp_path, load_rules(), ScanOptions())
    assert report["summary"]["errors"] == 1
    assert report["summary"]["files_scanned"] == 1


def test_exclude_skips_matching_files(tmp_path):
    ignored = tmp_path / "ignored"
    ignored.mkdir()
    (ignored / ".env").write_text("DEBUG=true\n", encoding="utf-8")
    report = scan_path(tmp_path, load_rules(), ScanOptions(exclude=("ignored",)))
    assert report["summary"]["files_scanned"] == 0
