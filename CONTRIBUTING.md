# Contributing

Thanks for improving Config Audit Kit.

## Development

```bash
python -m venv .venv
python -m pip install -e ".[dev]"
python -m pytest
```

## Pull requests

- Keep rules deterministic and explainable.
- Add or update tests for new scanners, reporters, or CLI behavior.
- Prefer Python standard library modules unless a dependency unlocks clear user value.
- Do not add network calls, telemetry, token collection, or upload behavior.
- Document new rule options in both the Chinese and English README sections.

## Security reports

Please do not publish real secrets in issues or test fixtures. Use synthetic examples that cannot authenticate to any real service.
