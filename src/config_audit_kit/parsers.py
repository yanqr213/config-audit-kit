from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from .models import FileRecord


SUPPORTED_NAMES = {"Dockerfile"}
SUPPORTED_SUFFIXES = {".env", ".json", ".toml", ".yaml", ".yml"}


def detect_kind(path: Path) -> str | None:
    name = path.name
    suffix = path.suffix.lower()
    parts = {part.lower() for part in path.parts}
    if name in SUPPORTED_NAMES or name.lower().startswith("dockerfile"):
        return "dockerfile"
    if ".github" in parts and "workflows" in parts and suffix in {".yml", ".yaml"}:
        return "github-actions"
    if name == ".env" or suffix == ".env" or name.startswith(".env."):
        return "env"
    if suffix == ".json":
        return "json"
    if suffix == ".toml":
        return "toml"
    if suffix in {".yaml", ".yml"}:
        return "yaml"
    return None


def parse_file(path: Path, root: Path) -> FileRecord:
    text = path.read_text(encoding="utf-8", errors="replace")
    kind = detect_kind(path) or "unknown"
    data: Any = None
    pairs: dict[str, str] = {}
    if kind == "env":
        pairs = parse_env(text)
    elif kind == "json":
        data = json.loads(text)
        pairs = flatten_mapping(data)
    elif kind == "toml":
        data = tomllib.loads(text)
        pairs = flatten_mapping(data)
    elif kind in {"yaml", "github-actions"}:
        data = parse_simple_yaml(text)
        pairs = flatten_mapping(data)
    relpath = path.relative_to(root).as_posix()
    return FileRecord(path=path, relpath=relpath, kind=kind, text=text, lines=tuple(text.splitlines()), data=data, pairs=pairs)


def parse_env(text: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].strip()
        if "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        pairs[key.strip()] = _strip_quotes(value.strip())
    return pairs


def parse_simple_yaml(text: str) -> Any:
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]
    last_key_at_indent: dict[int, str] = {}
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if line.startswith("- "):
            item_text = line[2:].strip()
            if not isinstance(parent, list):
                continue
            parent.append(_yaml_scalar(item_text))
            continue
        if ":" not in line or isinstance(parent, list):
            continue
        key, value = line.split(":", 1)
        key = _strip_quotes(key.strip())
        value = value.strip()
        if not value:
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
            last_key_at_indent[indent] = key
        else:
            parent[key] = _yaml_scalar(value)
    return root


def flatten_mapping(data: Any, prefix: str = "") -> dict[str, str]:
    pairs: dict[str, str] = {}
    if isinstance(data, dict):
        for key, value in data.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                pairs.update(flatten_mapping(value, path))
            elif isinstance(value, list):
                pairs[path] = ",".join(str(item) for item in value)
            else:
                pairs[path] = "" if value is None else str(value)
    return pairs


def line_for_key(lines: tuple[str, ...], key: str) -> int | None:
    pattern = re.compile(rf"^\s*[\"']?(?:export\s+)?{re.escape(key)}[\"']?\s*[:=]", re.IGNORECASE)
    dotted_tail = key.rsplit(".", 1)[-1]
    tail_pattern = re.compile(rf"^\s*[\"']?{re.escape(dotted_tail)}[\"']?\s*[:=]", re.IGNORECASE)
    for index, line in enumerate(lines, start=1):
        if pattern.search(line) or tail_pattern.search(line):
            return index
    return None


def _yaml_scalar(value: str) -> Any:
    value = value.split(" #", 1)[0].strip()
    if value in {"[]", "{}"}:
        return [] if value == "[]" else {}
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "none", "~"}:
        return None
    return _strip_quotes(value)


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value
