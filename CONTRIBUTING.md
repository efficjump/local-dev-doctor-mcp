# Contributing

Use Python 3.11 or newer and uv. Keep discovery evidence-linked, never persist environment values,
and add regression tests for command and path boundaries.

```bash
uv sync --all-extras
uv run ruff format --check .
uv run ruff check .
uv run mypy src
uv run pytest --cov
uv build
```
