"""Small shared helpers: JSON I/O, timestamps, run metadata, subprocesses."""

from __future__ import annotations

import getpass
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:6]}"


def read_json(path: Path | str) -> Any:
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def write_json(path: Path | str, data: Any) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=False, default=str)
        fh.write("\n")
    os.replace(tmp, path)
    return path


def source_metadata() -> dict[str, Any]:
    """Where this run came from: GitHub Actions context, or the local machine."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        rid = os.environ.get("GITHUB_RUN_ID", "")
        return {
            "type": "github-actions",
            "event": os.environ.get("GITHUB_EVENT_NAME"),
            "repository": repo,
            "branch": os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME"),
            "commit": os.environ.get("GITHUB_SHA"),
            "actor": os.environ.get("GITHUB_ACTOR"),
            "workflow": os.environ.get("GITHUB_WORKFLOW"),
            "run_id": rid,
            "run_url": f"{server}/{repo}/actions/runs/{rid}" if repo and rid else None,
        }
    return {
        "type": "local",
        "event": "manual",
        "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
        "commit": _git("rev-parse", "HEAD"),
        "actor": _safe_user(),
    }


def _safe_user() -> str | None:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - platform dependent
        return None


def _git(*args: str) -> str | None:
    if not shutil.which("git"):
        return None
    try:
        out = subprocess.run(["git", *args], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip() or None


def find_tool(name: str) -> str:
    """Locate a CLI tool; DEVSECOPS_<NAME> overrides PATH lookup."""
    override = os.environ.get(f"DEVSECOPS_{name.upper()}")
    if override:
        return override
    found = shutil.which(name)
    if not found:
        raise FileNotFoundError(
            f"'{name}' was not found on PATH. Install it or set DEVSECOPS_{name.upper()} to its full path."
        )
    return found


def checkov_command() -> list[str]:
    """Run Checkov through the current interpreter when it is installed there.

    This avoids the pip console-script launcher, which breaks on Windows when
    the virtualenv path contains spaces.
    """
    if importlib.util.find_spec("checkov") is not None:
        return [sys.executable, "-m", "checkov.main"]
    return [find_tool("checkov")]


def run(cmd: Sequence[str], cwd: Path | str | None = None, env: dict[str, str | None] | None = None,
        echo: bool = True, timeout: int = 1800) -> subprocess.CompletedProcess:
    if echo:
        print(f"$ {' '.join(str(c) for c in cmd)}", flush=True)
    full_env = {**os.environ, **(env or {})}
    full_env = {k: v for k, v in full_env.items() if v is not None}
    return subprocess.run(
        [str(c) for c in cmd], cwd=cwd, env=full_env, capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=timeout,
    )
