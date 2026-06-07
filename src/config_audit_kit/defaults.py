from __future__ import annotations

DEFAULT_RULES: dict[str, object] = {
    "required_keys": ["DATABASE_URL", "SECRET_KEY"],
    "dangerous_defaults": [
        {"key": "DEBUG", "values": ["true", "1", "yes", "on"], "severity": "high"},
        {"key": "NODE_ENV", "values": ["development"], "severity": "medium"},
        {"key": "APP_ENV", "values": ["dev", "development", "local"], "severity": "medium"},
        {"key": "PASSWORD", "values": ["password", "changeme", "admin", "root"], "severity": "critical"},
        {"key": "SECRET_KEY", "values": ["secret", "changeme", "please-change-me"], "severity": "critical"},
    ],
    "secret_patterns": [
        {"name": "AWS access key", "pattern": r"AKIA[0-9A-Z]{16}", "severity": "critical"},
        {"name": "GitHub token", "pattern": r"gh[pousr]_[A-Za-z0-9_]{30,}", "severity": "critical"},
        {"name": "Private key block", "pattern": r"-----BEGIN (RSA |EC |OPENSSH |DSA |)?PRIVATE KEY-----", "severity": "critical"},
        {"name": "Slack token", "pattern": r"xox[baprs]-[A-Za-z0-9-]{20,}", "severity": "high"},
        {"name": "Generic API secret", "pattern": r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*[\"']?[A-Za-z0-9_./+=-]{20,}", "severity": "high"},
    ],
    "dangerous_ports": [
        {"port": 22, "severity": "high", "reason": "SSH should rarely be exposed by application containers."},
        {"port": 2375, "severity": "critical", "reason": "Docker API without TLS is highly sensitive."},
        {"port": 3306, "severity": "medium", "reason": "Database ports should not be public by default."},
        {"port": 5432, "severity": "medium", "reason": "Database ports should not be public by default."},
        {"port": 6379, "severity": "high", "reason": "Redis is frequently deployed without strong authentication."},
        {"port": 9200, "severity": "medium", "reason": "Search/database APIs should be network restricted."},
    ],
    "ci": {
        "flag_write_all_permissions": True,
        "flag_pull_request_target": True,
        "flag_unpinned_actions": True,
    },
}
