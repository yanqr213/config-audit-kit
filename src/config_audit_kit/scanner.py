from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any, Iterable

from .models import FileRecord, Finding, ScanOptions
from .parsers import detect_kind, line_for_key, parse_file


DEFAULT_EXCLUDES = (
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
)


def scan_path(root: Path, rules: dict[str, Any], options: ScanOptions) -> dict[str, Any]:
    root = root.resolve()
    records: list[FileRecord] = []
    errors: list[dict[str, str]] = []
    for path in iter_candidate_files(root, options):
        try:
            records.append(parse_file(path, root))
        except Exception as exc:  # pragma: no cover - message surfaced in scan report
            errors.append({"file": path.relative_to(root).as_posix(), "error": str(exc)})
    findings: list[Finding] = []
    findings.extend(check_required_keys(records, rules, options))
    for record in records:
        findings.extend(check_dangerous_defaults(record, rules))
        findings.extend(check_secret_patterns(record, rules))
        if record.kind == "dockerfile":
            findings.extend(check_dockerfile(record, rules))
        if record.kind == "github-actions":
            findings.extend(check_github_actions(record, rules))
    findings = sorted(findings, key=lambda item: (item.file, item.line or 0, item.rule_id, item.message))
    return {
        "tool": "config-audit-kit",
        "schema_version": "1.0",
        "root": str(root),
        "summary": summarize(findings, len(records), len(errors)),
        "findings": [finding.as_dict() for finding in findings],
        "errors": errors,
    }


def iter_candidate_files(root: Path, options: ScanOptions) -> Iterable[Path]:
    if root.is_file():
        if detect_kind(root):
            yield root
        return
    excludes = set(DEFAULT_EXCLUDES) | set(options.exclude)
    for path in sorted(root.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(root).as_posix()
        if any(_matches(rel, pattern) or pattern in path.parts for pattern in excludes):
            continue
        if options.include and not any(_matches(rel, pattern) for pattern in options.include):
            continue
        if not detect_kind(path):
            continue
        if path.stat().st_size > options.max_file_size:
            continue
        yield path


def check_required_keys(records: list[FileRecord], rules: dict[str, Any], options: ScanOptions) -> list[Finding]:
    required = tuple(options.required_keys or tuple(rules.get("required_keys", ())))
    if not required:
        return []
    present = {key for record in records for key in record.pairs}
    findings: list[Finding] = []
    for key in required:
        if key not in present:
            findings.append(
                Finding(
                    rule_id="required-key",
                    title="Missing required configuration key",
                    severity="high",
                    file=".",
                    line=None,
                    message=f"Required key {key} was not found in scanned configuration files.",
                    evidence=key,
                    recommendation="Add the key or adjust required_keys in the rules file.",
                )
            )
    return findings


def check_dangerous_defaults(record: FileRecord, rules: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules.get("dangerous_defaults", []):
        key = str(rule["key"])
        values = {str(value).lower() for value in rule.get("values", [])}
        for pair_key, pair_value in record.pairs.items():
            if pair_key.lower().endswith(key.lower()) and str(pair_value).lower() in values:
                findings.append(
                    Finding(
                        rule_id="dangerous-default",
                        title="Dangerous default value",
                        severity=rule.get("severity", "medium"),
                        file=record.relpath,
                        line=line_for_key(record.lines, pair_key),
                        message=f"{pair_key} uses a risky default value.",
                        evidence=f"{pair_key}={pair_value}",
                        recommendation="Use production-safe defaults and inject sensitive values at deploy time.",
                    )
                )
    return findings


def check_secret_patterns(record: FileRecord, rules: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules.get("secret_patterns", []):
        pattern = re.compile(str(rule["pattern"]))
        for index, line in enumerate(record.lines, start=1):
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id="secret-pattern",
                        title=f"Possible secret: {rule['name']}",
                        severity=rule.get("severity", "high"),
                        file=record.relpath,
                        line=index,
                        message="A value matched a secret-like pattern.",
                        evidence=_redact(line.strip()),
                        recommendation="Remove committed secrets, rotate exposed credentials, and load values from a secret manager.",
                    )
                )
    return findings


def check_dockerfile(record: FileRecord, rules: dict[str, Any]) -> list[Finding]:
    dangerous = {int(item["port"]): item for item in rules.get("dangerous_ports", [])}
    findings: list[Finding] = []
    for index, line in enumerate(record.lines, start=1):
        stripped = line.strip()
        if not stripped.upper().startswith("EXPOSE "):
            continue
        ports = re.findall(r"\b(\d{2,5})(?:/(?:tcp|udp))?\b", stripped, flags=re.IGNORECASE)
        for port_text in ports:
            port = int(port_text)
            if port in dangerous:
                rule = dangerous[port]
                findings.append(
                    Finding(
                        rule_id="docker-exposed-port",
                        title="Risky exposed container port",
                        severity=rule.get("severity", "medium"),
                        file=record.relpath,
                        line=index,
                        message=f"Dockerfile exposes port {port}.",
                        evidence=stripped,
                        recommendation=str(rule.get("reason", "Restrict network exposure unless this is intentional.")),
                    )
                )
    return findings


def check_github_actions(record: FileRecord, rules: dict[str, Any]) -> list[Finding]:
    ci_rules = rules.get("ci", {})
    findings: list[Finding] = []
    for index, line in enumerate(record.lines, start=1):
        stripped = line.strip()
        lowered = stripped.lower()
        if ci_rules.get("flag_write_all_permissions", True):
            if lowered == "permissions: write-all" or re.match(r"^[a-z-]+:\s*write$", lowered):
                findings.append(
                    Finding(
                        rule_id="github-actions-permissions",
                        title="Broad GitHub Actions permission",
                        severity="high",
                        file=record.relpath,
                        line=index,
                        message="Workflow grants broad write permissions.",
                        evidence=stripped,
                        recommendation="Use least-privilege permissions for each job.",
                    )
                )
        if ci_rules.get("flag_pull_request_target", True) and "pull_request_target" in lowered:
            findings.append(
                Finding(
                    rule_id="github-actions-pull-request-target",
                    title="Privileged pull request workflow trigger",
                    severity="high",
                    file=record.relpath,
                    line=index,
                    message="pull_request_target can expose privileged context to untrusted PR code.",
                    evidence=stripped,
                    recommendation="Prefer pull_request unless the privileged behavior is explicitly required and guarded.",
                )
            )
        if ci_rules.get("flag_unpinned_actions", True):
            match = re.search(r"uses:\s*([^@\s]+)@([^\s#]+)", stripped)
            if match and not re.fullmatch(r"[a-fA-F0-9]{40}", match.group(2)):
                findings.append(
                    Finding(
                        rule_id="github-actions-unpinned-action",
                        title="Unpinned GitHub Action",
                        severity="medium",
                        file=record.relpath,
                        line=index,
                        message="Action reference is not pinned to a full commit SHA.",
                        evidence=stripped,
                        recommendation="Pin third-party actions to reviewed commit SHAs.",
                    )
                )
    return findings


def summarize(findings: list[Finding], files_scanned: int, errors: int) -> dict[str, Any]:
    counts = {severity: 0 for severity in ("critical", "high", "medium", "low", "info")}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return {
        "files_scanned": files_scanned,
        "findings": len(findings),
        "errors": errors,
        "by_severity": counts,
    }


def _matches(relpath: str, pattern: str) -> bool:
    return fnmatch.fnmatch(relpath, pattern) or fnmatch.fnmatch(Path(relpath).name, pattern)


def _redact(value: str) -> str:
    if len(value) <= 16:
        return "[redacted]"
    return value[:8] + "...[redacted]..." + value[-4:]
