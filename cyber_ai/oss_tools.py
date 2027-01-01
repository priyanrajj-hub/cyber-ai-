from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .models import Finding

TOOL_SPECS: tuple[dict[str, str], ...] = (
    {
        "name": "bandit",
        "kind": "Python SAST",
        "install": "py -3.13 -m pip install bandit",
        "purpose": "AST-based Python security analyzer (CWE-mapped).",
    },
    {
        "name": "gitleaks",
        "kind": "Secret scanner",
        "install": "winget install Gitleaks.Gitleaks",
        "purpose": "Detects leaked keys/tokens with strict redaction.",
    },
    {
        "name": "pip-audit",
        "kind": "Python SCA",
        "install": "py -3.13 -m pip install pip-audit",
        "purpose": "Audits Python requirements for known public CVEs.",
    },
    {
        "name": "semgrep",
        "kind": "Multi-lang SAST",
        "install": "py -3.13 -m pip install semgrep",
        "purpose": "Rule-based static security analysis across JS/TS/Py/Go.",
    },
    {
        "name": "trivy",
        "kind": "SCA & IaC",
        "install": "winget install AquaSecurity.Trivy",
        "purpose": "Scans lockfiles, Dockerfiles, and IaC configs offline.",
    },
    {
        "name": "npm",
        "kind": "Node SCA",
        "install": "Install Node.js LTS",
        "purpose": "Runs `npm audit --json` when package-lock.json exists.",
    },
)


def _check_playwright() -> bool:
    import importlib.util

    return importlib.util.find_spec("playwright") is not None


def detect_oss_tools() -> list[dict[str, Any]]:
    """Detect installed defensive open-source static analysis / SCA tools."""
    out: list[dict[str, Any]] = []
    for spec in TOOL_SPECS:
        exe = shutil.which(spec["name"])
        out.append(
            {
                "name": spec["name"],
                "kind": spec["kind"],
                "available": bool(exe),
                "path": exe or "",
                "purpose": spec["purpose"],
                "install": spec["install"],
            }
        )
    out.append(
        {
            "name": "playwright",
            "kind": "Browser QA",
            "available": _check_playwright(),
            "path": "python module" if _check_playwright() else "",
            "purpose": "Headless console errors, failed subresources, overflow, Web Vitals.",
            "install": "py -3.13 -m pip install playwright && py -3.13 -m playwright install chromium",
        }
    )
    return out


def _map_sev(raw: str) -> str:
    val = (raw or "").strip().lower()
    if val in ("critical",):
        return "critical"
    if val in ("high", "error"):
        return "high"
    if val in ("medium", "moderate", "warning"):
        return "medium"
    if val in ("low",):
        return "low"
    return "info"


def _run_bandit(root: Path, timeout: float = 25.0) -> tuple[list[Finding], str]:
    exe = shutil.which("bandit")
    if not exe:
        return [], ""
    try:
        proc = subprocess.run(
            [exe, "-r", str(root), "-f", "json", "-q", "--exit-zero", "-x", ".git,.venv,venv,node_modules,dist,build,reports"],
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        data = json.loads(proc.stdout or "{}")
    except Exception as exc:
        return [], f"bandit skipped ({type(exc).__name__})"

    findings: list[Finding] = []
    for item in data.get("results", [])[:40]:
        if not isinstance(item, dict):
            continue
        fname = str(item.get("filename", ""))
        try:
            rel = str(Path(fname).resolve().relative_to(root)).replace("\\", "/")
        except ValueError:
            rel = fname
        if rel.startswith("tests/") or "sentinel-ignore" in str(item.get("code", "")):
            continue
        cwe = ((item.get("issue_cwe") or {}).get("id"))
        ref = f"CWE-{cwe}" if cwe else ""
        findings.append(
            Finding(
                id=f"BANDIT_{item.get('test_id', 'ISSUE')}",
                category="code",
                severity=_map_sev(str(item.get("issue_severity", "low"))),
                title=f"[Bandit] {item.get('issue_text', 'Security issue')}",
                description=f"Confidence: {item.get('issue_confidence', 'UNKNOWN')}. Rule: {item.get('test_name', '')}.",
                location=f"{rel}:{item.get('line_number', 1)}",
                remediation=str(item.get("more_info", "Review flagged Python call and apply safe API usage.")),
                reference=ref,
            )
        )
    return findings, f"bandit ran ({len(findings)} finding(s))."


def _run_gitleaks(root: Path, timeout: float = 25.0) -> tuple[list[Finding], str]:
    exe = shutil.which("gitleaks")
    if not exe:
        return [], ""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            tmp_path = Path(tmp.name)
        proc = subprocess.run(
            [
                exe,
                "dir",
                str(root),
                "--no-banner",
                "--redact",
                "--exit-code",
                "0",
                "--report-format",
                "json",
                "--report-path",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        if proc.returncode not in (0, 1) or not tmp_path.exists():
            return [], f"gitleaks skipped (exit {proc.returncode})"
        raw = tmp_path.read_text(encoding="utf-8", errors="ignore").strip()
        items = json.loads(raw) if raw else []
    except Exception as exc:
        return [], f"gitleaks skipped ({type(exc).__name__})"
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    findings: list[Finding] = []
    if isinstance(items, list):
        for item in items[:30]:
            if not isinstance(item, dict):
                continue
            rel = str(item.get("File", "")).replace("\\", "/")
            if "reports/" in rel or rel.startswith("reports/"):
                continue
            rule_id = str(item.get("RuleID", "secret"))
            findings.append(
                Finding(
                    id=f"GITLEAKS_{rule_id.upper().replace('-', '_')}",
                    category="code",
                    severity="high",
                    title=f"[Gitleaks] Possible secret ({item.get('Description') or rule_id})",
                    description="Secret scanner flagged a high-signal credential pattern (value redacted).",
                    location=f"{rel}:{item.get('StartLine', 1)}",
                    evidence="REDACTED by gitleaks --redact",
                    remediation="Verify whether this is real; if so rotate the key and move it to env/secret storage.",
                    reference="CWE-798",
                )
            )
    return findings, f"gitleaks ran ({len(findings)} finding(s))."


def _run_pip_audit(root: Path, timeout: float = 25.0) -> tuple[list[Finding], str]:
    exe = shutil.which("pip-audit")
    req_files = [p for p in root.glob("requirements*.txt") if p.is_file()]
    if not exe or not req_files:
        return [], ""
    findings: list[Finding] = []
    notes: list[str] = []
    for req in req_files[:2]:
        try:
            proc = subprocess.run(
                [exe, "-r", str(req), "-f", "json", "--progress-spinner", "off"],
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
            )
            if not proc.stdout.strip():
                continue
            data = json.loads(proc.stdout)
        except Exception as exc:
            notes.append(f"pip-audit skipped on {req.name} ({type(exc).__name__})")
            continue
        for dep in data.get("dependencies", [])[:40]:
            vulns = dep.get("vulns") or []
            for v in vulns[:5]:
                vid = str(v.get("id", "CVE"))
                fix_vers = ", ".join(str(x) for x in (v.get("fix_versions") or []))
                findings.append(
                    Finding(
                        id=f"PIPAUDIT_{vid}",
                        category="code",
                        severity="high",
                        title=f"[pip-audit] {dep.get('name')}=={dep.get('version')} affected by {vid}",
                        description=str(v.get("description", "Known dependency advisory."))[:220],
                        location=req.name,
                        remediation=f"Upgrade {dep.get('name')} to fixed version: {fix_vers}." if fix_vers else "Check advisory for patched release.",
                        reference=vid,
                    )
                )
        notes.append(f"pip-audit checked {req.name} ({len(findings)} advisory hit(s)).")
    return findings, "; ".join(notes)


def run_oss_code_tools(code_dir: str | Path) -> tuple[list[Finding], list[str]]:
    """Run installed defensive OSS analyzers (Bandit, Gitleaks --redact, pip-audit) safely offline."""
    root = Path(code_dir).expanduser().resolve()
    if not root.is_dir():
        return [], []
    all_findings: list[Finding] = []
    notes: list[str] = []
    for runner in (_run_bandit, _run_gitleaks, _run_pip_audit):
        found, note = runner(root)
        all_findings.extend(found)
        if note:
            notes.append(note)
    return all_findings, notes
