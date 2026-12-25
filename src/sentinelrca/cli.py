"""Typer CLI for SentinelRCA."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings
from sentinelrca.eval.harness import evaluate_bundles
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
    console.print(f"  Status: [yellow]{pkg.status}[/yellow] | Outcome: {pkg.outcome_level}")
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
