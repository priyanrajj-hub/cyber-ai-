from __future__ import annotations

import json
import re
from pathlib import Path

from .models import Finding

UNPINNED_REQ_RE = re.compile(r"^([A-Za-z0-9_.\-]+(?:\[[^\]]+\])?)\s*$")
HTTP_URL_RE = re.compile(r"""http://(?!localhost|127\.0\.0\.1)[^\s'"]+""", re.IGNORECASE)
GHA_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-/]+)@([^\s#]+)")
GHA_EVENT_INTERP_RE = re.compile(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|discussion)\.")


def _audit_package_json(path: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError as exc:
        return [
            Finding(
                id="DEP_INVALID_JSON",
                category="code",
                severity="medium",
                title=f"Invalid JSON in {rel}: {exc.msg}",
                description="Broken manifest files break installs and CI builds.",
                location=rel,
                remediation="Fix the JSON syntax error.",
            )
        ]
    if not isinstance(data, dict):
        return findings

    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        unpinned = [name for name, ver in deps.items() if isinstance(ver, str) and ver.strip() in ("*", "latest", "")]
        if unpinned:
            findings.append(
                Finding(
                    id="DEP_NPM_UNPINNED",
                    category="code",
                    severity="medium",
                    title=f"{len(unpinned)} wildcard/latest npm dependency(ies) in {section}",
                    description="Floating `*`/`latest` ranges undermine reproducible builds and supply-chain safety.",
                    location=rel,
                    evidence=", ".join(sorted(unpinned)[:6]),
                    remediation="Pin explicit semver ranges and commit `package-lock.json`.",
                    reference="CWE-1104",
                )
            )
        http_deps = [f"{n}: {v}" for n, v in deps.items() if isinstance(v, str) and HTTP_URL_RE.search(v)]
        if http_deps:
            findings.append(
                Finding(
                    id="DEP_INSECURE_SOURCE",
                    category="code",
                    severity="high",
                    title="Dependency fetched over unencrypted HTTP",
                    description="Package URLs using `http://` risk tampering in transit.",
                    location=rel,
                    evidence=", ".join(http_deps[:4]),
                    remediation="Use `https://` registries or trusted npm versions with integrity locks.",
                )
            )

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        risky_hooks = [k for k in ("preinstall", "install", "postinstall") if k in scripts]
        if risky_hooks:
            findings.append(
                Finding(
                    id="DEP_NPM_LIFECYCLE_SCRIPT",
                    category="code",
                    severity="info",
                    title=f"Lifecycle install script(s) present: {', '.join(risky_hooks)}",
                    description="Install hooks execute arbitrary commands during `npm install`; review them periodically.",
                    location=rel,
                    remediation="Verify install scripts are minimal, deterministic, and necessary.",
                )
            )

    lock_candidates = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock")
    if not any((path.parent / lk).exists() for lk in lock_candidates):
        findings.append(
            Finding(
                id="DEP_NPM_NO_LOCKFILE",
                category="code",
                severity="low",
                title="No Node.js lockfile found alongside package.json",
                description="Without a lockfile, installs may silently pull different transitive package versions.",
                location=rel,
                remediation="Generate and commit `package-lock.json` (or `pnpm-lock.yaml`/`yarn.lock`).",
            )
        )
    return findings


def _audit_requirements(path: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    unpinned: list[str] = []
    http_lines: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-r", "-c", "-e", "--hash")):
            continue
        if line.startswith("--index-url") or line.startswith("--extra-index-url"):
            if HTTP_URL_RE.search(line):
                http_lines.append(line[:120])
            continue
        if line.startswith("-"):
            continue
        if HTTP_URL_RE.search(line):
            http_lines.append(line[:120])
            continue
        if UNPINNED_REQ_RE.match(line):
            unpinned.append(line)

    if http_lines:
        findings.append(
            Finding(
                id="DEP_PIP_HTTP_INDEX",
                category="code",
                severity="high",
                title="Python dependency source uses plain HTTP",
                description="Fetching packages over `http://` allows interception or substitution.",
                location=rel,
                evidence="; ".join(http_lines[:3]),
                remediation="Switch package URLs/indexes to `https://`.",
            )
        )
    if unpinned:
        findings.append(
            Finding(
                id="DEP_PIP_UNPINNED",
                category="code",
                severity="low",
                title=f"{len(unpinned)} unpinned Python requirement(s)",
                description="Packages without version constraints can introduce breaking changes or unexpected upgrades.",
                location=rel,
                evidence=", ".join(unpinned[:8]),
                remediation="Pin versions (e.g., `pkg==1.2.3`) or maintain a locked constraints file.",
            )
        )
    return findings


def _audit_github_workflow(path: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()

    if re.search(r"permissions\s*:\s*write-all\b", text):
        findings.append(
            Finding(
                id="CI_WRITE_ALL_PERMS",
                category="code",
                severity="medium",
                title="GitHub Actions grants `permissions: write-all`",
                description="Over-privileged `GITHUB_TOKEN` widens blast radius if a workflow step is compromised.",
                location=rel,
                remediation="Declare least-privilege permissions (e.g., `contents: read`).",
                reference="CWE-250",
            )
        )
    elif "permissions:" not in text:
        findings.append(
            Finding(
                id="CI_MISSING_PERMISSIONS",
                category="code",
                severity="info",
                title="GitHub Actions workflow omits explicit `permissions:` block",
                description="Explicit token permissions prevent relying on repository default write access.",
                location=rel,
                remediation="Add `permissions: { contents: read }` at workflow or job scope.",
            )
        )

    for idx, line in enumerate(lines, start=1):
        m = GHA_USES_RE.match(line)
        if m:
            action, ref = m.group(1), m.group(2)
            if ref.lower() in ("main", "master", "head", "latest"):
                findings.append(
                    Finding(
                        id="CI_UNPINNED_ACTION_BRANCH",
                        category="code",
                        severity="medium",
                        title=f"Workflow action pinned to mutable branch (`{action}@{ref}`)",
                        description="Mutable branches can change silently upstream.",
                        location=f"{rel}:{idx}",
                        remediation="Pin third-party actions to a full commit SHA (or immutable release tag).",
                        reference="CWE-829",
                    )
                )
        if GHA_EVENT_INTERP_RE.search(line):
            findings.append(
                Finding(
                    id="CI_UNSAFE_EVENT_INTERP",
                    category="code",
                    severity="high",
                    title="Untrusted GitHub event expression interpolated directly in workflow",
                    description="Direct `${{ github.event.* }}` interpolation in `run:` steps risks shell injection.",
                    location=f"{rel}:{idx}",
                    evidence=line.strip()[:140],
                    remediation="Pass event fields through an `env:` variable and quote it in shell commands.",
                    reference="CWE-78",
                )
            )
    return findings


def audit_dependencies_and_ci(code_dir: str | Path) -> list[Finding]:
    """Offline audit of dependency manifests and GitHub Actions workflow hygiene."""
    root = Path(code_dir).expanduser().resolve()
    findings: list[Finding] = []

    skip_parts = {".git", "node_modules", ".venv", "venv", "dist", "build", "target"}
    for pkg in root.rglob("package.json"):
        if any(p in skip_parts for p in pkg.relative_to(root).parts):
            continue
        rel = str(pkg.relative_to(root)).replace("\\", "/")
        findings.extend(_audit_package_json(pkg, rel))

    for req in root.rglob("requirements*.txt"):
        if any(p in skip_parts for p in req.relative_to(root).parts):
            continue
        rel = str(req.relative_to(root)).replace("\\", "/")
        findings.extend(_audit_requirements(req, rel))

    wf_dir = root / ".github" / "workflows"
    if wf_dir.exists() and wf_dir.is_dir():
        for wf in sorted(wf_dir.iterdir()):
            if wf.suffix.lower() in (".yml", ".yaml") and wf.is_file():
                rel = str(wf.relative_to(root)).replace("\\", "/")
                findings.extend(_audit_github_workflow(wf, rel))

    return findings
