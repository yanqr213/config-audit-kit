import json

import pytest

from config_audit_kit.models import RuleValidationError
from config_audit_kit.rules import load_rules, rules_template, validate_rules


def test_default_rules_are_valid():
    validate_rules(load_rules())


def test_rules_template_is_valid_json():
    parsed = json.loads(rules_template())
    validate_rules(parsed)


def test_invalid_severity_fails_validation():
    with pytest.raises(RuleValidationError):
        validate_rules({"dangerous_defaults": [{"key": "DEBUG", "values": ["true"], "severity": "severe"}]})


def test_user_rules_merge_with_defaults(tmp_path):
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps({"required_keys": ["A"], "ci": {"flag_unpinned_actions": False}}), encoding="utf-8")
    rules = load_rules(rules_path)
    assert rules["required_keys"] == ["A"]
    assert rules["ci"]["flag_unpinned_actions"] is False
    assert "flag_write_all_permissions" in rules["ci"]
