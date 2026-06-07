from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from .defaults import DEFAULT_RULES
from .models import RuleValidationError, SEVERITIES


def load_rules(path: Path | None = None) -> dict[str, Any]:
    rules = copy.deepcopy(DEFAULT_RULES)
    if path is None:
        validate_rules(rules)
        return rules
    user_rules = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(user_rules, dict):
        raise RuleValidationError("Rules file must contain a JSON object.")
    rules = merge_rules(rules, user_rules)
    validate_rules(rules)
    return rules


def merge_rules(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key].update(value)
        else:
            merged[key] = value
    return merged


def validate_rules(rules: dict[str, Any]) -> None:
    if not isinstance(rules.get("required_keys", []), list):
        raise RuleValidationError("required_keys must be a list.")
    for key in rules.get("required_keys", []):
        if not isinstance(key, str) or not key:
            raise RuleValidationError("required_keys entries must be non-empty strings.")
    _validate_entries(rules, "dangerous_defaults", ("key", "values"))
    _validate_entries(rules, "secret_patterns", ("name", "pattern"))
    _validate_entries(rules, "dangerous_ports", ("port",))
    ci = rules.get("ci", {})
    if not isinstance(ci, dict):
        raise RuleValidationError("ci must be an object.")


def _validate_entries(rules: dict[str, Any], section: str, required: tuple[str, ...]) -> None:
    entries = rules.get(section, [])
    if not isinstance(entries, list):
        raise RuleValidationError(f"{section} must be a list.")
    for entry in entries:
        if not isinstance(entry, dict):
            raise RuleValidationError(f"{section} entries must be objects.")
        for key in required:
            if key not in entry:
                raise RuleValidationError(f"{section} entry is missing {key}.")
        severity = entry.get("severity", "medium")
        if severity not in SEVERITIES:
            raise RuleValidationError(f"{section} severity must be one of {', '.join(SEVERITIES)}.")


def rules_template() -> str:
    return json.dumps(DEFAULT_RULES, indent=2, sort_keys=True) + "\n"


EXPLANATIONS: dict[str, str] = {
    "required-key": "Checks whether configured required keys appear in any scanned config file.",
    "dangerous-default": "Flags values such as DEBUG=true, development environments, and placeholder credentials.",
    "secret-pattern": "Searches file contents for common token, private key, and API-secret patterns.",
    "docker-exposed-port": "Inspects Dockerfile EXPOSE instructions and reports risky service ports.",
    "github-actions-permissions": "Reports workflow permissions that grant write-all or broad write scopes.",
    "github-actions-pull-request-target": "Warns when pull_request_target is used because it runs with privileged repository context.",
    "github-actions-unpinned-action": "Warns when third-party actions are referenced by mutable tags or branches instead of commit SHAs.",
}
