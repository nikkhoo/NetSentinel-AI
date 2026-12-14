"""Guards against committing secrets, datasets or model binaries, and against unsafe example config."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from app.core.config import Settings
from pydantic import ValidationError

REPO = Path(__file__).resolve().parents[1]
FORBIDDEN_SUFFIXES = {".pcap", ".pcapng", ".joblib", ".pkl", ".pickle", ".parquet", ".onnx", ".ubj", ".env"}


def _tracked_or_untracked_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],  # noqa: S607
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    return [REPO / line for line in out if line]


def test_no_dataset_model_or_secret_files_would_be_committed() -> None:
    bad = [
        str(p.relative_to(REPO))
        for p in _tracked_or_untracked_files()
        if p.suffix in FORBIDDEN_SUFFIXES and "fixtures" not in p.parts
    ]
    assert bad == []
    assert not any(p.name == ".env" for p in _tracked_or_untracked_files())


def test_env_example_secrets_are_rejected_as_placeholders() -> None:
    """Copying .env.example verbatim must not yield a working deployment."""
    values: dict[str, str] = {}
    for line in (REPO / ".env.example").read_text().splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, _, val = line.partition("=")
            values[key.strip()] = val.strip()
    assert "SECRET_KEY" in values
    with pytest.raises(ValidationError):
        Settings(_env_file=None, database_url="postgresql://u@h/db", secret_key=values["SECRET_KEY"])


def test_gitignore_blocks_data_and_artifacts() -> None:
    text = (REPO / ".gitignore").read_text()
    for entry in ("data/", "artifacts/", ".env", "*.joblib", "*.pcap"):
        assert entry in text
