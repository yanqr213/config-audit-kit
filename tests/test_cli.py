import json

from config_audit_kit.cli import main


def test_init_and_validate_rules(tmp_path, capsys):
    rules = tmp_path / "rules.json"
    assert main(["init-rules", "--output", str(rules)]) == 0
    assert rules.exists()
    assert main(["validate-rules", str(rules)]) == 0
    output = capsys.readouterr().out
    assert "Rules file is valid." in output


def test_scan_json_output(tmp_path, capsys):
    (tmp_path / ".env").write_text("DEBUG=true\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--required-key", "DATABASE_URL"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema_version"] == "1.0"
    assert report["summary"]["findings"] >= 2


def test_scan_markdown_output_file(tmp_path):
    (tmp_path / ".env").write_text("DEBUG=true\nDATABASE_URL=x\nSECRET_KEY=y\n", encoding="utf-8")
    output = tmp_path / "report.md"
    assert main(["scan", str(tmp_path), "--format", "markdown", "--output", str(output)]) == 0
    text = output.read_text(encoding="utf-8")
    assert "# Config Audit Report" in text
    assert "dangerous-default" in text


def test_fail_on_returns_nonzero(tmp_path):
    (tmp_path / ".env").write_text("DEBUG=true\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--required-key", "DATABASE_URL", "--fail-on", "high"]) == 1


def test_explain_known_rule(capsys):
    assert main(["explain", "github-actions-permissions"]) == 0
    output = capsys.readouterr().out.lower()
    assert "permission" in output
