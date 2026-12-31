from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .models import Finding

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__",
    "dist", "build", ".next", ".nuxt", "out", "coverage", "reports",
    ".pytest_cache", ".mypy_cache", "target",
}
TEXT_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".html", ".htm", ".vue", ".svelte", ".css", ".scss",
    ".json", ".yaml", ".yml", ".toml", ".env", ".cfg", ".ini",
    ".sh", ".ps1", ".sql", ".go", ".rs", ".java",
}
MAX_FILE_BYTES = 1024 * 1024  # 1 MiB
MAX_FILES = 500


@dataclass(frozen=True)
class CodeRule:
    id: str
    severity: str
    title: str
    description: str
    remediation: str
    pattern: re.Pattern[str]
    exts: tuple[str, ...] = ()
    redact: bool = False
    reference: str = ""


CODE_RULES: tuple[CodeRule, ...] = (
    CodeRule(
        id="CODE_PRIVATE_KEY",
        severity="critical",
        title="Private key material committed in source file",
        description="PEM private key header detected in local source tree.",
        remediation="Remove the key from source control, rotate it immediately, and load from a secrets manager.",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        redact=True,
        reference="CWE-798",
    ),
    CodeRule(
        id="CODE_AWS_KEY",
        severity="critical",
        title="Possible hardcoded AWS access key ID",
        description="Pattern matches an AWS access key prefix (`AKIA`/`ASIA`).",
        remediation="Revoke/rotate the key in IAM and inject credentials via environment variables or IAM roles.",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        redact=True,
        reference="CWE-798",
    ),
    CodeRule(
        id="CODE_GITHUB_TOKEN",
        severity="critical",
        title="Possible hardcoded GitHub token",
        description="Pattern matches a GitHub personal/OAuth/fine-grained token.",
        remediation="Revoke the token in GitHub settings and use runtime secrets instead.",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{22,}"),
        redact=True,
        reference="CWE-798",
    ),
    CodeRule(
        id="CODE_GOOGLE_API_KEY",
        severity="high",
        title="Possible hardcoded Google/Gemini API key",
        description="Pattern matches a Google API key prefix (`AIza...`).",
        remediation="Rotate the key, restrict it by referrer/API scope, and read from environment variables.",
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        redact=True,
        reference="CWE-798",
    ),
    CodeRule(
        id="CODE_GENERIC_SECRET_ASSIGN",
        severity="high",
        title="Potential hardcoded secret or credential assignment",
        description="A variable named like a password/token/secret/api_key appears assigned a string literal.",
        remediation="Move secrets to `.env` (gitignored) or a dedicated secrets manager and load via env vars.",
        pattern=re.compile(
            r"""(?i)\b(?:api_?key|secret_?key|client_?secret|access_?token|auth_?token|db_?password|password)\s*[:=]\s*['"](?!your_|example|placeholder|changeme|test|dummy|<|\$)[^'"]{12,}['"]"""
        ),
        redact=True,
        reference="CWE-798",
    ),
    CodeRule(
        id="CODE_JS_DANGEROUS_HTML",
        severity="medium",
        title="Unsafe HTML sink (`innerHTML` / `dangerouslySetInnerHTML`)",
        description="Inserting unsanitized strings into HTML sinks risks DOM-based XSS.",
        remediation="Prefer `textContent`/React JSX escaping, or sanitize strictly with DOMPurify before rendering.",
        pattern=re.compile(r"\b(dangerouslySetInnerHTML|outerHTML\s*=|innerHTML\s*=|document\.write\s*\()"),
        exts=(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte"),
        reference="CWE-79",
    ),
    CodeRule(
        id="CODE_JS_EVAL",
        severity="high",
        title="Dynamic code execution via eval() or new Function()",
        description="Dynamic JS evaluation weakens CSP and introduces code-injection risk if fed untrusted data.",
        remediation="Replace `eval`/`new Function` with `JSON.parse` or structured lookup maps.",
        pattern=re.compile(r"(?<![.\w])(?:eval\s*\(|new\s+Function\s*\()"),
        exts=(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"),
        reference="CWE-95",
    ),
    CodeRule(
        id="CODE_JS_WEAK_HASH",
        severity="low",
        title="Weak hash algorithm (`md5`/`sha1`) referenced",
        description="MD5 and SHA-1 are unsuitable for passwords or cryptographic integrity checks.",
        remediation="Use Argon2/scrypt/bcrypt for passwords and SHA-256/SHA-3 for integrity digests.",
        pattern=re.compile(r"\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)"),
        exts=(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
        reference="CWE-327",
    ),
)

TODO_RE = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b")


def _redact_line(line: str, match: re.Match[str]) -> str:
    val = match.group(0)
    if len(val) <= 8:
        masked = "***REDACTED***"
    else:
        masked = f"{val[:4]}...REDACTED...({len(val)} chars)"
    return (line[: match.start()] + masked + line[match.end() :]).strip()[:160]


def _check_python_ast(path: Path, rel: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError as exc:
        findings.append(
            Finding(
                id="CODE_PY_SYNTAX_ERROR",
                category="code",
                severity="high",
                title=f"Python syntax error: {exc.msg}",
                description="File failed AST parsing and will error at import/runtime.",
                location=f"{rel}:{exc.lineno or 1}",
                remediation="Fix the syntax error before running or deploying.",
            )
        )
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                findings.append(
                    Finding(
                        id="CODE_PY_EVAL_EXEC",
                        category="code",
                        severity="high",
                        title=f"Dynamic code execution via `{node.func.id}()`",
                        description="Using `eval`/`exec` makes static verification harder and risks injection.",
                        location=f"{rel}:{node.lineno}",
                        remediation="Replace with `ast.literal_eval()` for literals or explicit branching/dispatch.",
                        reference="CWE-95",
                    )
                )
            elif isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""

                if owner == "subprocess":
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            findings.append(
                                Finding(
                                    id="CODE_PY_SHELL_TRUE",
                                    category="code",
                                    severity="high",
                                    title="subprocess invoked with shell=True",
                                    description="Invoking a shell with `shell=True` increases command-injection exposure when inputs vary.",
                                    location=f"{rel}:{node.lineno}",
                                    remediation="Pass an argument list (`['cmd', arg]`) with `shell=False`.",
                                    reference="CWE-78",
                                )
                            )
                elif owner == "yaml" and attr == "load":
                    has_safe_loader = any(
                        kw.arg == "Loader" and "Safe" in ast.unparse(kw.value)
                        for kw in node.keywords
                    )
                    if not has_safe_loader:
                        findings.append(
                            Finding(
                                id="CODE_PY_YAML_LOAD",
                                category="code",
                                severity="medium",
                                title="Unsafe yaml.load() call without SafeLoader",
                                description="Unrestricted YAML loading can deserialize arbitrary objects.",
                                location=f"{rel}:{node.lineno}",
                                remediation="Use `yaml.safe_load(...)` or pass `Loader=yaml.SafeLoader`.",
                                reference="CWE-502",
                            )
                        )
                elif owner == "pickle" and attr in ("load", "loads"):
                    findings.append(
                        Finding(
                            id="CODE_PY_PICKLE_LOAD",
                            category="code",
                            severity="medium",
                            title="pickle deserialization detected",
                            description="Deserializing untrusted pickle bytes can execute arbitrary code.",
                            location=f"{rel}:{node.lineno}",
                            remediation="Use JSON or strict schema formats for any external or persistent untrusted data.",
                            reference="CWE-502",
                        )
                    )
                elif owner == "hashlib" and attr in ("md5", "sha1"):
                    findings.append(
                        Finding(
                            id="CODE_WEAK_HASH",
                            category="code",
                            severity="low",
                            title=f"Weak hash algorithm (`hashlib.{attr}`)",
                            description="MD5 and SHA-1 are unsuitable for passwords or cryptographic integrity checks.",
                            location=f"{rel}:{node.lineno}",
                            remediation="Use Argon2/scrypt/bcrypt for passwords and SHA-256/SHA-3 for integrity digests.",
                            reference="CWE-327",
                        )
                    )
                elif attr == "execute" and node.args and isinstance(node.args[0], ast.JoinedStr):
                    prefix = "".join(
                        v.value for v in node.args[0].values[:1] if isinstance(v, ast.Constant) and isinstance(v.value, str)
                    ).lstrip().upper()
                    if prefix.startswith(("SELECT", "INSERT", "UPDATE", "DELETE")):
                        findings.append(
                            Finding(
                                id="CODE_SQL_FSTRING",
                                category="code",
                                severity="high",
                                title="Possible SQL query built via f-string interpolation",
                                description="Interpolating variables directly into SQL strings risks SQL injection.",
                                location=f"{rel}:{node.lineno}",
                                remediation="Use parameterized queries / prepared statements.",
                                reference="CWE-89",
                            )
                        )

                for kw in node.keywords:
                    if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        findings.append(
                            Finding(
                                id="CODE_PY_VERIFY_FALSE",
                                category="code",
                                severity="medium",
                                title="TLS certificate verification disabled (`verify=False`)",
                                description="Disabling TLS verification exposes requests to interception/MITM.",
                                location=f"{rel}:{node.lineno}",
                                remediation="Remove `verify=False` or pass a valid CA bundle path.",
                                reference="CWE-295",
                            )
                        )
                    elif kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(
                            Finding(
                                id="CODE_PY_DEBUG_TRUE",
                                category="code",
                                severity="low",
                                title="Debug mode enabled (`debug=True`)",
                                description="Leaving debug mode on in production can expose interactive tracebacks.",
                                location=f"{rel}:{node.lineno}",
                                remediation="Read debug flags from an environment variable defaulting to `False`.",
                                reference="CWE-489",
                            )
                        )

        if isinstance(node, ast.ExceptHandler) and node.type is None:
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(
                    Finding(
                        id="CODE_PY_BARE_EXCEPT_PASS",
                        category="code",
                        severity="low",
                        title="Silent bare `except: pass` block",
                        description="Swallowing all exceptions hides real bugs and makes debugging hard.",
                        location=f"{rel}:{node.lineno}",
                        remediation="Catch specific exception types and log or handle failures explicitly.",
                    )
                )
    return findings


def audit_code_directory(code_dir: str | Path, max_files: int = MAX_FILES) -> tuple[list[Finding], int, list[str]]:
    """Run offline static hygiene & secret-redacted analysis on a local directory."""
    root = Path(code_dir).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Code directory does not exist or is not a folder: {code_dir}")

    findings: list[Finding] = []
    notes: list[str] = []
    files_scanned = 0
    todo_count = 0
    console_log_count = 0
    has_env_file = False

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git"))
        for fname in sorted(filenames):
            if files_scanned >= max_files:
                notes.append(f"Stopped code scan at max_files={max_files} limit.")
                break
            fpath = Path(dirpath) / fname
            if fname == ".env" or (fname.startswith(".env.") and fname not in (".env.example", ".env.sample", ".env.template")):
                has_env_file = True
                rel_env = str(fpath.relative_to(root)).replace("\\", "/")
                findings.append(
                    Finding(
                        id="CODE_ENV_FILE_PRESENT",
                        category="code",
                        severity="info",
                        title=f"Environment file present: {rel_env}",
                        description="Verify this file is listed in `.gitignore` and never committed to git.",
                        location=rel_env,
                        remediation="Confirm `.env*` (except `.env.example`) is ignored in `.gitignore`.",
                    )
                )
                continue

            ext = fpath.suffix.lower()
            if ext not in TEXT_EXTS:
                continue
            try:
                size = fpath.stat().st_size
                if size > MAX_FILE_BYTES or size == 0:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1
            rel = str(fpath.relative_to(root)).replace("\\", "/")
            # Skip template example env files for secret regexes
            is_example_env = fname in (".env.example", ".env.sample", ".env.template")

            lines = content.splitlines()
            for idx, line in enumerate(lines, start=1):
                if len(line) > 2000 or "sentinel-ignore" in line:
                    continue
                if TODO_RE.search(line):
                    todo_count += 1
                if ext in (".js", ".jsx", ".ts", ".tsx") and "console.log(" in line:
                    console_log_count += 1

                for rule in CODE_RULES:
                    if rule.exts and ext not in rule.exts:
                        continue
                    if is_example_env and rule.redact:
                        continue
                    m = rule.pattern.search(line)
                    if not m:
                        continue
                    evidence = _redact_line(line, m) if rule.redact else line.strip()[:140]
                    findings.append(
                        Finding(
                            id=rule.id,
                            category="code",
                            severity=rule.severity,
                            title=rule.title,
                            description=rule.description,
                            location=f"{rel}:{idx}",
                            evidence=evidence,
                            remediation=rule.remediation,
                            reference=rule.reference,
                        )
                    )

            if ext == ".py":
                findings.extend(_check_python_ast(fpath, rel, content))

        if files_scanned >= max_files:
            break

    if todo_count > 0:
        notes.append(f"Found {todo_count} TODO/FIXME/HACK/XXX marker(s) across scanned files.")
    if console_log_count > 5:
        findings.append(
            Finding(
                id="CODE_JS_CONSOLE_LOGS",
                category="code",
                severity="info",
                title=f"{console_log_count} console.log() call(s) across JS/TS files",
                description="Leftover debug logs add noise and can leak internal state in client consoles.",
                location=str(root.name),
                remediation="Remove noisy debug logs or gate them behind a dev logger.",
            )
        )
    if has_env_file:
        gitignore = root / ".gitignore"
        if not gitignore.exists() or ".env" not in gitignore.read_text(encoding="utf-8", errors="ignore"):
            findings.append(
                Finding(
                    id="CODE_ENV_NOT_GITIGNORED",
                    category="code",
                    severity="high",
                    title=".env file exists without a matching .gitignore entry",
                    description="Environment files containing local secrets risk being accidentally committed.",
                    location=".gitignore",
                    remediation="Add `.env` and `.env.local` to `.gitignore`.",
                    reference="CWE-538",
                )
            )

    return findings, files_scanned, notes
