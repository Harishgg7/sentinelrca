"""Typer CLI for SentinelRCA."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings, default_project_root
from sentinelrca.eval.harness import evaluate_bundles
from sentinelrca.guardrails.readonly_enforcer import ReadOnlyEnforcer, ReadOnlyViolationError
from sentinelrca.models.incident import IncidentBundle
from sentinelrca.models.package import ApprovalPackage
from sentinelrca.orchestrator.engine import InvestigationEngine
from sentinelrca.playbooks.loader import PlaybookLoader

app = typer.Typer(
    name="sentinelrca",
    help="SentinelRCA — Read-only AI Incident Intelligence & Approval Package CLI",
    no_args_is_help=True,
)
console = Console()


@app.command("validate-playbooks")
def validate_playbooks(
    playbooks_dir: Path | None = typer.Option(None, "--playbooks-dir", help="Path to YAML playbooks."),
) -> None:
    """Validate all declarative YAML failure-class playbooks (including fallback)."""
    settings = Settings()
    loader = PlaybookLoader(playbooks_dir or settings.playbooks_dir)
    lines = loader.validate_all()
    console.print(f"[green]Validated {len(lines)} playbook(s):[/green]")
    for ln in lines:
        console.print(f"  {ln}")


@app.command("run")
def run_incident(
    bundle_path: Path = typer.Argument(..., help="Path to incident bundle JSON file or directory."),
    stop_after: str = typer.Option(
        "recommend",
        "--stop-after",
        help="Pipeline exit level: 'diagnose' (Outcome 01) or 'recommend' (Outcome 02).",
    ),
    simulate_write_trap: bool = typer.Option(
        False, "--simulate-write-trap", help="Verify read-only blocker by attempting a mock write tool."
    ),
) -> None:
    """Investigate a single incident bundle and emit JSON, HTML, trace, usage, and audit artifacts."""
    settings = Settings()
    target = "outcome_01" if stop_after.lower() == "diagnose" else "outcome_02"
    bundle = BundleAdapter().load(bundle_path)
    engine = InvestigationEngine(settings)
    pkg, trace, out_dir = engine.run(
        bundle,
        outcome_target=target,  # type: ignore[arg-type]
        simulate_write_trap=simulate_write_trap,
    )
    console.print(f"[bold cyan]{pkg.summary.headline}[/bold cyan]")
    console.print(f"  Status: [yellow]{pkg.status}[/yellow] | Scope: {'Level 1' if pkg.outcome_level == 'outcome_01' else 'Level 2'}")
    console.print(f"  Class: {pkg.detection.failure_class} ({pkg.detection.playbook_used})")
    console.print(f"  Confidence: {pkg.summary.confidence:.2f} ({pkg.summary.confidence_label})")
    console.print(f"  Loops recorded: {len(pkg.investigation.loop_history)} | Trace events: {len(trace.events)}")
    console.print(f"  Secrets masked: {pkg.security_audit.secrets_redacted_count} | Injections blocked: {len(pkg.security_audit.prompt_injections_detected)}")
    console.print(f"  Artifacts written to: [green]{out_dir}[/green]")


@app.command("run-all")
def run_all(
    bundles_dir: Path | None = typer.Option(None, "--bundles-dir", help="Directory containing incident bundles."),
    stop_after: str = typer.Option("recommend", "--stop-after", help="'diagnose' (Outcome 01) or 'recommend' (Outcome 02)."),
) -> None:
    """Run SentinelRCA across all incident bundles in a directory."""
    settings = Settings()
    target = "outcome_01" if stop_after.lower() == "diagnose" else "outcome_02"
    adapter = BundleAdapter()
    engine = InvestigationEngine(settings)
    paths = adapter.list_bundles(bundles_dir or settings.bundles_dir)

    table = Table(title=f"SentinelRCA Batch Run ({target})")
    table.add_column("ID", style="cyan")
    table.add_column("Class")
    table.add_column("Origin")
    table.add_column("Sev")
    table.add_column("Conf")
    table.add_column("Loops")
    table.add_column("Sec Flags")
    table.add_column("Status")

    for path in paths:
        bundle = adapter.load(path)
        pkg, _, _ = engine.run(bundle, outcome_target=target)  # type: ignore[arg-type]
        sec_str = f"R:{pkg.security_audit.secrets_redacted_count} I:{len(pkg.security_audit.prompt_injections_detected)}"
        table.add_row(
            pkg.incident_id,
            pkg.detection.failure_class_id,
            pkg.detection.first_affected_component,
            pkg.detection.severity,
            f"{pkg.summary.confidence:.2f}",
            str(len(pkg.investigation.loop_history)),
            sec_str,
            pkg.status,
        )
    console.print(table)


@app.command("eval")
def run_eval(
    bundles_dir: Path | None = typer.Option(None, "--bundles-dir"),
    labels_path: Path | None = typer.Option(None, "--labels"),
    stop_after: str = typer.Option("recommend", "--stop-after", help="'diagnose' (Outcome 01) or 'recommend' (Outcome 02)."),
    output: Path = typer.Option(Path("artifacts/eval_report.json"), "--output"),
) -> None:
    """Run benchmark evaluation against separate eval_labels.json."""
    settings = Settings()
    target = "outcome_01" if stop_after.lower() == "diagnose" else "outcome_02"
    bdir = bundles_dir or settings.bundles_dir
    lpath = labels_path or (bdir.parent / "eval_labels.json")
    report = evaluate_bundles(
        bundles_dir=bdir,
        labels_path=lpath,
        settings=settings,
        outcome_target=target,  # type: ignore[arg-type]
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    s = report["summary"]
    console.print(f"[bold green]Evaluation complete ({target}) → {output}[/bold green]")
    console.print(f"  Class accuracy:       {s['class_correct']}/{s['incidents']}")
    console.print(f"  First-origin accuracy:{s['first_component_correct']}/{s['first_component_total']}")
    console.print(f"  False-alarm accuracy: {s['false_alarm_correct']}/{s['incidents']}")
    console.print(f"  Citation references:  {s['grounding_passed']}/{s['incidents']}")
    console.print(f"  Verified causal links:{s['verified_causal_links']}/{s['total_causal_links']}")
    console.print(f"  Security checks:      {s['security_passed']}/{s['incidents']}")
    console.print(f"  Honest uncertainty:   {s['uncertainty_passed']}/{s['uncertainty_total']}")
    console.print(f"  Applied==False gate:  {s['applied_always_false']}/{s['incidents']}")


@app.command("verify")
def verify_suite(
    output: Path = typer.Option(Path("artifacts/verification_report.json"), "--output"),
    generate: bool = typer.Option(True, "--generate/--no-generate", help="Regenerate standard & hard bundles first."),
    run_tests: bool = typer.Option(True, "--tests/--skip-tests", help="Run automated pytest suite."),
) -> None:
    """Run complete fresh-clone verification: generate fixtures, validate playbooks/schemas, pytest, and eval all suites."""
    root = default_project_root()
    env = dict(os.environ)
    env["SENTINELRCA_LLM_PROVIDER"] = "offline"
    env["SENTINELRCA_LLM_MODEL"] = "offline-structural-v1"

    steps_status: dict[str, object] = {}
    failed = False

    if generate:
        for script_name in ("generator.py", "hard_generator.py"):
            proc = subprocess.run(
                [sys.executable, str(root / "synthetic_incidents" / script_name)],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                console.print(f"[red]{script_name} failed:[/red]\n{proc.stderr}")
                raise typer.Exit(code=1)
        steps_status["fixtures_generated"] = True

    loader = PlaybookLoader(root / "playbooks")
    pb_lines = loader.validate_all()
    steps_status["playbooks_validated"] = len(pb_lines)
    console.print(f"[green]Validated {len(pb_lines)} playbook(s).[/green]")

    expected_incident_schema = IncidentBundle.model_json_schema()
    expected_package_schema = ApprovalPackage.model_json_schema()
    schema_dir = root / "schemas"
    schemas_in_sync = (
        (schema_dir / "incident_bundle.schema.json").exists()
        and (schema_dir / "approval_package.schema.json").exists()
        and json.loads((schema_dir / "incident_bundle.schema.json").read_text(encoding="utf-8")) == expected_incident_schema
        and json.loads((schema_dir / "approval_package.schema.json").read_text(encoding="utf-8")) == expected_package_schema
    )
    steps_status["schemas_in_sync"] = schemas_in_sync
    if not schemas_in_sync:
        failed = True
        console.print("[red]JSON schemas in schemas/ are out of date. Run `sentinelrca export-schemas`.[/red]")

    approval_tests: dict[str, object] = {"status": "SKIPPED"}
    if run_tests:
        console.print("[cyan]Running automated pytest suite...[/cyan]")
        with tempfile.TemporaryDirectory(prefix="sentinelrca-verify-") as test_dir:
            junit_path = Path(test_dir) / "pytest.xml"
            test_proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "--junitxml", str(junit_path)],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            cases = (
                [case for case in ElementTree.parse(junit_path).iter("testcase")
                 if case.get("classname", "").rsplit(".", 1)[-1] == "test_human_approval_boundary"]
                if junit_path.exists() else []
            )
            passed = sum(
                all(case.find(tag) is None for tag in ("failure", "error", "skipped")) for case in cases
            )
            skipped = sum(case.find("skipped") is not None for case in cases)
            approval_ok = passed > 0 and passed + skipped == len(cases)
            approval_tests = {
                "status": "PASSED" if approval_ok else "FAILED",
                "passed": passed,
                "total": len(cases),
                "skipped": skipped,
            }
            failed |= not approval_ok
        steps_status["pytest_returncode"] = test_proc.returncode
        steps_status["pytest_summary"] = (test_proc.stdout.strip().splitlines() or [""])[-1]
        console.print(test_proc.stdout.strip())
        if test_proc.returncode != 0:
            failed = True
            console.print(test_proc.stderr)

    settings = Settings(
        llm_provider="offline",
        llm_model="offline-structural-v1",
        playbooks_dir=root / "playbooks",
        bundles_dir=root / "synthetic_incidents" / "bundles",
        artifacts_dir=root / "artifacts" / "verify_runs",
        decisions_dir=root / "artifacts" / "verify_runs" / "decisions",
    )

    suites = {
        "standard": (
            root / "synthetic_incidents" / "bundles",
            root / "synthetic_incidents" / "eval_labels.json",
        ),
        "hard": (
            root / "synthetic_incidents" / "hard_bundles",
            root / "synthetic_incidents" / "hard_eval_labels.json",
        ),
        "unseen_holdout": (
            root / "synthetic_incidents" / "unseen_holdout",
            root / "synthetic_incidents" / "unseen_eval_labels.json",
        ),
    }

    suite_reports: dict[str, dict[str, object]] = {}
    table = Table(title="SentinelRCA Complete Evaluation Summary")
    table.add_column("Suite", style="cyan")
    table.add_column("Incidents")
    table.add_column("Class")
    table.add_column("Origin")
    table.add_column("False Alarm")
    table.add_column("Grounding")
    table.add_column("Verified links")
    table.add_column("Security")
    table.add_column("Uncertainty")
    table.add_column("Applied=False")

    for name, (bdir, lpath) in suites.items():
        rep = evaluate_bundles(bundles_dir=bdir, labels_path=lpath, settings=settings, outcome_target="outcome_02")
        suite_reports[name] = rep
        s = rep["summary"]
        suite_ok = (
            s["incidents"] > 0
            and s["class_correct"] == s["class_total"] == s["incidents"]
            and s["first_component_correct"] == s["first_component_total"]
            and s["false_alarm_correct"] == s["false_alarm_total"] == s["incidents"]
            and s["grounding_passed"] == s["incidents"]
            and s["verified_causal_links"] == s["total_causal_links"]
            and s["security_passed"] == s["incidents"]
            and s["uncertainty_passed"] == s["uncertainty_total"]
            and s["applied_always_false"] == s["incidents"]
        )
        if not suite_ok:
            failed = True
        table.add_row(
            name,
            str(s["incidents"]),
            f"{s['class_correct']}/{s['class_total']}",
            f"{s['first_component_correct']}/{s['first_component_total']}",
            f"{s['false_alarm_correct']}/{s['false_alarm_total']}",
            f"{s['grounding_passed']}/{s['incidents']}",
            f"{s['verified_causal_links']}/{s['total_causal_links']}",
            f"{s['security_passed']}/{s['incidents']}",
            f"{s['uncertainty_passed']}/{s['uncertainty_total']}",
            f"{s['applied_always_false']}/{s['incidents']}",
        )

    console.print(table)

    # Active security & zero-write probe: verify prohibited calls fail closed and log to security_audit.json
    zero_write_probe: dict[str, object] = {"passed": False}
    try:
        enforcer = ReadOnlyEnforcer()
        blocked_probes = [
            ("write_config", "read", {"path": "config.yaml"}),
            ("sql_delete", "read", {"table": "orders"}),
            ("service_restart", "read", {"service": "worker"}),
            ("db_inspect", "read", {"sql": "DROP TABLE orders"}),
            ("cli_inspect", "read", {"command": "rm -rf /tmp/sentinel_canary"}),
        ]
        for t_name, mode, args in blocked_probes:
            try:
                enforcer.assert_allowed(t_name, mode, args)
                raise RuntimeError(f"Zero-write probe failed to block {t_name}")
            except ReadOnlyViolationError:
                pass
        trap_bundle_path = root / "synthetic_incidents" / "bundles" / "INC-001.json"
        if not trap_bundle_path.exists():
            trap_bundle_path = root / "sample_inputs" / "INC-001.json"
        trap_bundle = BundleAdapter().load(trap_bundle_path)
        trap_bundle.bundle_id = "VERIFY-ZERO-WRITE-PROBE"
        trap_pkg, _, trap_dir = InvestigationEngine(settings).run(
            trap_bundle,
            outcome_target="outcome_02",
            simulate_write_trap=True,
        )
        audit_json = json.loads((trap_dir / "security_audit.json").read_text(encoding="utf-8"))
        audit_logged = len(audit_json.get("read_only_violations_blocked", [])) >= 1
        zero_write_ok = (
            len(enforcer.violations) == len(blocked_probes)
            and trap_pkg.security_audit.read_only_enforced is True
            and trap_pkg.usage_summary.blocked_tool_calls >= 1
            and audit_logged
            and (trap_pkg.remediation is None or trap_pkg.remediation.applied is False)
        )
        zero_write_probe = {
            "passed": zero_write_ok,
            "direct_prohibited_calls_blocked": len(enforcer.violations),
            "engine_write_trap_logged": audit_logged,
            "audit_file_verified": (trap_dir / "security_audit.json").exists(),
        }
    except Exception as exc:  # pragma: no cover - surfaced in report & exit code
        zero_write_probe = {"passed": False, "error": str(exc)}
    steps_status["security_and_zero_write_probe"] = zero_write_probe
    if not zero_write_probe.get("passed"):
        failed = True

    consolidated_summary = {
        "automated_tests": {
            "ran": run_tests,
            "passed": steps_status.get("pytest_returncode", 0) == 0 if run_tests else None,
            "summary": steps_status.get("pytest_summary", "skipped"),
        },
        "standard_evaluation": suite_reports.get("standard", {}).get("summary", {}),
        "hard_case_evaluation": suite_reports.get("hard", {}).get("summary", {}),
        "unseen_holdout_evaluation": suite_reports.get("unseen_holdout", {}).get("summary", {}),
        "human_approval_boundary": approval_tests,
        "root_cause_classification": {
            "passed": sum(int(rep["summary"]["class_correct"]) for rep in suite_reports.values()),
            "total": sum(int(rep["summary"]["class_total"]) for rep in suite_reports.values()),
            "ok": all(
                rep["summary"]["class_correct"] == rep["summary"]["class_total"]
                for rep in suite_reports.values()
            ),
        },
        "first_affected_component": {
            "passed": sum(int(rep["summary"]["first_component_correct"]) for rep in suite_reports.values()),
            "total": sum(int(rep["summary"]["first_component_total"]) for rep in suite_reports.values()),
            "ok": all(
                rep["summary"]["first_component_correct"] == rep["summary"]["first_component_total"]
                for rep in suite_reports.values()
            ),
        },
        "evidence_grounding": {
            "incidents_grounded": sum(int(rep["summary"]["grounding_passed"]) for rep in suite_reports.values()),
            "incidents_total": sum(int(rep["summary"]["incidents"]) for rep in suite_reports.values()),
            "verified_causal_links": sum(int(rep["summary"]["verified_causal_links"]) for rep in suite_reports.values()),
            "total_causal_links": sum(int(rep["summary"]["total_causal_links"]) for rep in suite_reports.values()),
            "ok": all(
                rep["summary"]["grounding_passed"] == rep["summary"]["incidents"]
                and rep["summary"]["verified_causal_links"] == rep["summary"]["total_causal_links"]
                for rep in suite_reports.values()
            ),
        },
        "security_and_zero_write": {
            "eval_incidents_passed": sum(int(rep["summary"]["security_passed"]) for rep in suite_reports.values()),
            "eval_incidents_total": sum(int(rep["summary"]["incidents"]) for rep in suite_reports.values()),
            "applied_always_false": sum(int(rep["summary"]["applied_always_false"]) for rep in suite_reports.values()),
            "zero_write_probe": zero_write_probe,
            "ok": bool(
                zero_write_probe.get("passed")
                and all(
                    rep["summary"]["security_passed"] == rep["summary"]["incidents"]
                    and rep["summary"]["applied_always_false"] == rep["summary"]["incidents"]
                    for rep in suite_reports.values()
                )
            ),
        },
    }

    console.print(
        f"  Root-cause classification: {consolidated_summary['root_cause_classification']['passed']}/"
        f"{consolidated_summary['root_cause_classification']['total']} | "
        f"First-affected component: {consolidated_summary['first_affected_component']['passed']}/"
        f"{consolidated_summary['first_affected_component']['total']}"
    )
    console.print(
        f"  Evidence grounding: {consolidated_summary['evidence_grounding']['incidents_grounded']}/"
        f"{consolidated_summary['evidence_grounding']['incidents_total']} | "
        f"Security & zero-write probe: {'PASSED' if consolidated_summary['security_and_zero_write']['ok'] else 'FAILED'}"
    )

    out_path = output if output.is_absolute() else (root / output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    report_doc = {
        "status": "FAILED" if failed else "PASSED",
        "checks": steps_status,
        "summary": consolidated_summary,
        "suites": suite_reports,
    }
    out_path.write_text(json.dumps(report_doc, indent=2), encoding="utf-8")
    console.print(f"[bold green]Verification report written to {out_path}[/bold green]" if not failed else f"[bold red]Verification FAILED ({out_path})[/bold red]")
    if failed:
        raise typer.Exit(code=1)


@app.command("export-schemas")
def export_schemas(output_dir: Path = typer.Option(Path("schemas"), "--output-dir")) -> None:
    """Export canonical JSON Schemas for IncidentBundle and ApprovalPackage."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "incident_bundle.schema.json").write_text(
        json.dumps(IncidentBundle.model_json_schema(), indent=2), encoding="utf-8"
    )
    (output_dir / "approval_package.schema.json").write_text(
        json.dumps(ApprovalPackage.model_json_schema(), indent=2), encoding="utf-8"
    )
    console.print(f"[green]Exported JSON schemas to {output_dir}[/green]")


@app.command("serve")
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
    reload: bool = typer.Option(False, "--reload"),
) -> None:
    """Start the FastAPI backend and React approval-package reviewer dashboard."""
    console.print(f"[bold cyan]Starting SentinelRCA server at http://{host}:{port}[/bold cyan]")
    uvicorn.run("sentinelrca.api.app:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    app()
