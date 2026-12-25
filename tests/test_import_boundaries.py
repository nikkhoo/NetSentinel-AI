"""Enforces the one-way dependency rules from DECISIONS.md D-001 / docs/architecture/02-dependency-map.md.

The scanner is exercised on a deliberately violating temporary tree to prove it detects violations.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Rule:
    """Files under `source` (a directory relative to the scan root) must not import `forbidden`."""

    source: str
    forbidden: tuple[str, ...]
    why: str


RULES = (
    Rule("ml/netsentinel_ml", ("app",), "libraries never import the backend"),
    Rule("traffic/netsentinel_traffic", ("app",), "libraries never import the backend"),
    Rule("traffic/netsentinel_traffic", ("netsentinel_ml",), "traffic is the lowest layer"),
    Rule("ml/netsentinel_ml/training", ("netsentinel_ml.inference",), "training must not use inference"),
    Rule("backend/app/core", ("app.api", "app.services", "app.repositories"), "core is a leaf layer"),
    Rule("backend/app/models", ("app.api", "app.services", "app.repositories"), "ORM is below services"),
    Rule(
        "backend/app/security",
        ("app.api", "app.services", "app.repositories", "app.models"),
        "security primitives are below services and know nothing of HTTP or the database",
    ),
    Rule("backend/app/repositories", ("app.api", "app.services"), "repositories sit below services"),
    Rule("backend/app/services", ("app.api",), "services sit below the API"),
    Rule("backend/app/api", ("app.repositories", "app.models"), "API talks to services, not the DB layer"),
)


def _imported_modules(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.append(node.module)
            found.extend(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def _matches(module: str, prefix: str) -> bool:
    return module == prefix or module.startswith(prefix + ".")


def find_violations(root: Path, rules: tuple[Rule, ...] = RULES) -> list[str]:
    violations: list[str] = []
    for rule in rules:
        base = root / rule.source
        if not base.exists():
            continue
        for py in sorted(base.rglob("*.py")):
            reported: set[str] = set()  # one violation per file and banned prefix
            for module in _imported_modules(py):
                for banned in rule.forbidden:
                    if banned not in reported and _matches(module, banned):
                        reported.add(banned)
                        violations.append(f"{py.relative_to(root)} imports {module} ({rule.why})")
    return violations


def test_repository_respects_import_boundaries() -> None:
    assert find_violations(REPO) == []


def test_scanner_detects_violations(tmp_path: Path) -> None:
    """Demonstrates the check fails when a forbidden import is introduced."""
    lib = tmp_path / "ml" / "netsentinel_ml" / "training"
    lib.mkdir(parents=True)
    (lib / "bad.py").write_text("from app.models import User\nimport netsentinel_ml.inference\n")
    api = tmp_path / "backend" / "app" / "api"
    api.mkdir(parents=True)
    (api / "bad.py").write_text("from app.repositories.users import UserRepo\n")
    found = find_violations(tmp_path)
    assert len(found) == 3
    assert any("libraries never import the backend" in v for v in found)
    assert any("training must not use inference" in v for v in found)
    assert any("API talks to services" in v for v in found)


def test_scanner_allows_clean_code(tmp_path: Path) -> None:
    ok = tmp_path / "backend" / "app" / "api"
    ok.mkdir(parents=True)
    (ok / "good.py").write_text("from app.services.alerts import AlertService\nimport app.core.config\n")
    assert find_violations(tmp_path) == []


def test_security_package_boundary_is_enforced(tmp_path: Path) -> None:
    """Demonstrates app/security cannot import the API, services, repositories or ORM models."""
    sec = tmp_path / "backend" / "app" / "security"
    sec.mkdir(parents=True)
    (sec / "bad.py").write_text(
        "from app.api.deps import client_ip\nimport app.services.audit\nfrom app.repositories import users\n"
        "from app.models.auth import User\n"
    )
    (sec / "good.py").write_text("from app.core.config import Settings\nimport jwt\n")
    found = find_violations(tmp_path)
    assert len(found) == 4
    assert all("security primitives are below services" in v and "bad.py" in v for v in found)


def test_services_package_boundary_is_enforced(tmp_path: Path) -> None:
    """Demonstrates app/services cannot import the API layer but may use repositories, models and core."""
    svc = tmp_path / "backend" / "app" / "services"
    svc.mkdir(parents=True)
    (svc / "bad.py").write_text("from app.api.deps import client_ip\n")
    (svc / "good.py").write_text(
        "from app.repositories.users import UserRepository\nfrom app.models.auth import User\n"
        "from app.core.config import Settings\nfrom app.security.passwords import hash_password\n"
    )
    found = find_violations(tmp_path)
    assert len(found) == 1
    assert all("services sit below the API" in v and "bad.py" in v for v in found)
