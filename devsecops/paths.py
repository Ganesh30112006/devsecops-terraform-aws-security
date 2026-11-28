"""Well-known project locations. REPORTS_DIR can be moved with DEVSECOPS_REPORTS_DIR."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ENVIRONMENTS_DIR = ROOT / "terraform" / "environments"
POLICY_DIR = ROOT / "policies" / "opa"
POLICY_DATA_DIR = POLICY_DIR / "data"
POLICY_CONFIG = POLICY_DATA_DIR / "policy_config.json"

CONFIG_DIR = ROOT / "config"
CHECKOV_CONFIG = CONFIG_DIR / "checkov.yaml"
SEVERITY_MAP = CONFIG_DIR / "checkov_severity.json"
GATE_CONFIG = CONFIG_DIR / "gate.json"
EXCEPTIONS = CONFIG_DIR / "exceptions.json"
COMPLIANCE_MAP = CONFIG_DIR / "compliance_map.json"


def reports_dir() -> Path:
    return Path(os.environ.get("DEVSECOPS_REPORTS_DIR", ROOT / "reports")).resolve()


def history_dir() -> Path:
    return reports_dir() / "history"


def latest_dir(environment: str) -> Path:
    return reports_dir() / "latest" / environment


def raw_dir(environment: str) -> Path:
    return reports_dir() / "raw" / environment
