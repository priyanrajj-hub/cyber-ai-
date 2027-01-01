from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .diff import diff_report_files
from .load_bench import run_loopback_benchmark
from .model_catalog import SUPPORTED_PROVIDERS, catalog_payload, get_modelfile_template
from .oss_tools import detect_oss_tools
from .reporter import safe_slug, write_reports
from .scanner import run_audit
from .server import serve


def _print_summary(report_dict: dict) -> None:
    print(f"\nTarget: {report_dict['target']}")
    print(f"Overall Score: {report_dict['overall_score']}/100")
    if report_dict["scores"]:
        parts = ", ".join(f"{k}={v}" for k, v in report_dict["scores"].items())
        print(f"Category Scores: {parts}")
    sc = report_dict["severity_counts"]
    print(
        f"Findings: critical={sc.get('critical', 0)} high={sc.get('high', 0)} "
        f"medium={sc.get('medium', 0)} low={sc.get('low', 0)} info={sc.get('info', 0)}"
    )
    ai = report_dict.get("ai_summary") or {}
    if ai.get("executive_summary"):
        print(f"Summary ({ai.get('provider', 'offline')}): {ai['executive_summary']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyber-ai",
        description="SentinelAudit — Defensive web QA, passive security posture, static code hygiene, and performance auditor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Run QA, passive security posture, performance, and/or offline code audit.")
    scan.add_argument("--url", help="Target http(s) URL (read-only passive audit).")
    scan.add_argument("--code-dir", help="Local directory for offline static hygiene & secret-redacted audit.")
    scan.add_argument("--max-pages", type=int, default=10, help="Max same-origin pages to crawl (1-50).")
    scan.add_argument("--max-assets", type=int, default=30, help="Max linked assets/links to check (0-50).")
    scan.add_argument("--browser", action="store_true", help="Enable optional Playwright console/layout/Web Vitals check.")
    scan.add_argument("--bench", action="store_true", help="Run loopback-only latency benchmark (localhost/127.0.0.1/::1 only).")
    scan.add_argument("--bench-requests", type=int, default=40, help="Requests for loopback benchmark (1-200).")
    scan.add_argument("--bench-concurrency", type=int, default=5, help="Concurrency for loopback benchmark (1-20).")
    scan.add_argument("--no-ai", action="store_true", help="Force deterministic offline analyst.")
    scan.add_argument(
        "--ai-provider",
        choices=SUPPORTED_PROVIDERS,
        default=None,
        help="AI backend: auto, offline, ollama, openai_compat, groq, openrouter, huggingface, gemini.",
    )
    scan.add_argument("--ai-model", help="Override model ID (e.g. qwen3.5, openrouter/free, gemini-2.5-flash).")
    scan.add_argument("--ai-base-url", help="Override base URL for ollama or openai_compat (e.g. http://127.0.0.1:1234/v1).")
    scan.add_argument("--ignore-robots", action="store_true", help="Ignore robots.txt Disallow rules during crawl.")
    scan.add_argument("--oss-tools", action="store_true", help="Run installed defensive OSS scanners (Bandit, Gitleaks --redact, pip-audit) on --code-dir.")
    scan.add_argument("--out-dir", default="./reports", help="Directory to write JSON/MD/HTML reports.")
    scan.add_argument("--name", help="Optional report filename stem.")

    diff_cmd = sub.add_parser("diff", help="Compare two SentinelAudit JSON reports for regressions and fixes.")
    diff_cmd.add_argument("baseline", help="Path to older baseline JSON report.")
    diff_cmd.add_argument("current", help="Path to newer current JSON report.")
    diff_cmd.add_argument("--json", action="store_true", help="Print full JSON diff payload.")

    code = sub.add_parser("code", help="Shorthand for offline static code, dependency, and CI hygiene audit.")
    code.add_argument("path", help="Local repository/directory path.")
    code.add_argument("--no-ai", action="store_true")
    code.add_argument("--ai-provider", choices=SUPPORTED_PROVIDERS, default=None)
    code.add_argument("--ai-model")
    code.add_argument("--ai-base-url")
    code.add_argument("--oss-tools", action="store_true", help="Also run installed Bandit, Gitleaks (--redact), and pip-audit.")
    code.add_argument("--out-dir", default="./reports")
    code.add_argument("--name")

    tools_cmd = sub.add_parser("tools", help="Check installed defensive open-source security analyzers.")
    tools_cmd.add_argument("--json", action="store_true")

    models_cmd = sub.add_parser("models", help="List curated free/open-weight defensive security models and provider status.")
    models_cmd.add_argument("--probe-local", action="store_true", help="Check local Ollama server (127.0.0.1:11434) for pulled models.")
    models_cmd.add_argument("--discover", action="store_true", help="Query live public free models from OpenRouter (and Groq if key set).")
    models_cmd.add_argument("--json", action="store_true", help="Print JSON output.")
    models_cmd.add_argument("--modelfile", help="Print a ready-to-use Ollama Modelfile template for a supported alias.")

    bench = sub.add_parser("bench", help="Run bounded concurrency latency benchmark on a loopback dev server.")
    bench.add_argument("url", help="Loopback URL (http://127.0.0.1:... or http://localhost:...).")
    bench.add_argument("--requests", type=int, default=40, help="Total requests (1-200).")
    bench.add_argument("--concurrency", type=int, default=5, help="Concurrent workers (1-20).")

    srv = sub.add_parser("serve", help="Start the localhost-only web dashboard (127.0.0.1).")
    srv.add_argument("--port", type=int, default=8787)
    srv.add_argument("--reports-dir", default="./reports")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            report = run_audit(
                url=args.url,
                code_dir=args.code_dir,
                max_pages=args.max_pages,
                max_assets=args.max_assets,
                use_browser=args.browser,
                run_bench=args.bench,
                bench_requests=args.bench_requests,
                bench_concurrency=args.bench_concurrency,
                use_ai=not args.no_ai,
                ai_model=args.ai_model,
                ai_provider=args.ai_provider,
                ai_base_url=args.ai_base_url,
                respect_robots=not args.ignore_robots,
                use_oss_tools=args.oss_tools,
            )
            stem = args.name or safe_slug(f"audit_{report.target}")
            paths = write_reports(report, args.out_dir, stem=stem)
            _print_summary(report.to_dict())
            print(f"Reports written:\n  HTML: {paths['html']}\n  MD:   {paths['markdown']}\n  JSON: {paths['json']}")
            return 0

        if args.command == "code":
            report = run_audit(
                code_dir=args.path,
                use_ai=not args.no_ai,
                ai_model=args.ai_model,
                ai_provider=args.ai_provider,
                ai_base_url=args.ai_base_url,
                use_oss_tools=args.oss_tools,
            )
            stem = args.name or safe_slug(f"code_{Path(args.path).name}")
            paths = write_reports(report, args.out_dir, stem=stem)
            _print_summary(report.to_dict())
            print(f"Reports written:\n  HTML: {paths['html']}\n  MD:   {paths['markdown']}\n  JSON: {paths['json']}")
            return 0

        if args.command == "tools":
            tools = detect_oss_tools()
            if args.json:
                print(json.dumps({"tools": tools}, indent=2))
                return 0
            print("Defensive Open-Source Security & QA Tools:")
            for t in tools:
                state = "READY" if t["available"] else "unset"
                print(f"  - {t['name']:12s} [{state:5s}] {t['kind']:16s} — {t['purpose']}")
                if not t["available"]:
                    print(f"      install: {t['install']}")
            return 0

        if args.command == "models":
            if args.modelfile:
                print(get_modelfile_template(args.modelfile))
                return 0
            data = catalog_payload(probe_local=args.probe_local, discover=args.discover)
            if args.json:
                print(json.dumps(data, indent=2))
                return 0
            print("Providers (readiness only — secret values are never displayed):")
            for name, info in data["providers"].items():
                state = "READY" if info.get("configured") else "unset"
                extra = f" | local={info['local_models']}" if info.get("local_models") else ""
                print(f"  - {name:14s} [{state:5s}] default={info.get('default_model')} ({info.get('privacy')}){extra}")
            print("\nCurated Free / Open-Weight Defensive Cybersecurity Models:")
            for m in data["models"]:
                print(f"  - {m['alias']:24s} {m['name']} [{m['source']}] — {m['model_id']}")
                print(f"      {m['focus']} | {m['memory_hint']} | {m['privacy']}")
            disc = data.get("discovered") or {}
            if disc.get("openrouter_free"):
                print(f"\nLive OpenRouter :free models ({len(disc['openrouter_free'])}):")
                for item in disc["openrouter_free"][:12]:
                    print(f"  - {item['id']} (ctx={item.get('context') or 'n/a'})")
            if disc.get("groq_active"):
                print(f"\nLive Groq active models ({len(disc['groq_active'])}):")
                for item in disc["groq_active"][:12]:
                    print(f"  - {item['id']} (ctx={item.get('context') or 'n/a'})")
            print(f"\nModelfile templates available: {', '.join(data['modelfile_aliases'])}")
            print("Example: cyber-ai models --modelfile foundation-sec-instruct")
            return 0

        if args.command == "diff":
            delta = diff_report_files(args.baseline, args.current)
            if args.json:
                print(json.dumps(delta, indent=2))
            else:
                sign = "+" if delta["overall_delta"] > 0 else ""
                print(
                    f"Score: {delta['overall_old']} -> {delta['overall_new']} ({sign}{delta['overall_delta']})"
                )
                print(
                    f"Findings: +{delta['added_count']} added | -{delta['fixed_count']} fixed | "
                    f"{delta['unchanged_count']} unchanged"
                )
                if delta["added"]:
                    print("\nNew issues:")
                    for f in delta["added"][:15]:
                        print(f"  + [{f.get('severity', '').upper()}] {f.get('title')} ({f.get('location')})")
                if delta["fixed"]:
                    print("\nFixed issues:")
                    for f in delta["fixed"][:15]:
                        print(f"  - [{f.get('severity', '').upper()}] {f.get('title')} ({f.get('location')})")
            return 0

        if args.command == "bench":
            result = run_loopback_benchmark(
                args.url, requests_count=args.requests, concurrency=args.concurrency
            )
            print(json.dumps(result.to_dict(), indent=2))
            return 0

        if args.command == "serve":
            serve(port=args.port, reports_dir=args.reports_dir)
            return 0
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    return 0
