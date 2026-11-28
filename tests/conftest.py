import json
import shutil
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parent.parent


def load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _no_github_side_effects(monkeypatch):
    """Tests must not write to the CI run summary or step outputs."""
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)


@pytest.fixture
def reports_dir(tmp_path, monkeypatch):
    """Isolated reports directory so tests never touch the real reports/."""
    monkeypatch.setenv("DEVSECOPS_REPORTS_DIR", str(tmp_path / "reports"))
    return tmp_path / "reports"


def tool_available(name: str) -> bool:
    import os
    return bool(os.environ.get(f"DEVSECOPS_{name.upper()}") or shutil.which(name))
