"""Dynamic YAML playbook registry, validator, and semantic domain matcher."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from sentinelrca.models.incident import IncidentBundle
from sentinelrca.models.playbook import Playbook


def _tokenize(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


class PlaybookLoader:
    """Loads all declarative failure-class playbooks from a directory.

    Adding a new failure class requires ONLY adding a new *.yaml file conforming
    to playbooks/_schema.yaml — zero Python code changes are required.
    """

    def __init__(self, playbooks_dir: Path) -> None:
        self.playbooks_dir = Path(playbooks_dir)
        self.playbooks: dict[str, Playbook] = {}
        self.fallback: Playbook | None = None
        self.reload()

    def reload(self) -> None:
        self.playbooks.clear()
        self.fallback = None
        if not self.playbooks_dir.exists():
            raise FileNotFoundError(f"Playbooks directory not found: {self.playbooks_dir}")

        for path in sorted(self.playbooks_dir.glob("*.yaml")):
            if path.name == "_schema.yaml":
                continue
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError(f"Invalid playbook YAML in {path}: expected mapping.")
            pb = Playbook.model_validate(raw)
            if pb.id in self.playbooks:
                raise ValueError(f"Duplicate playbook id '{pb.id}' in {path}")
            self.playbooks[pb.id] = pb
            if pb.is_fallback:
                self.fallback = pb

        if self.fallback is None:
            raise ValueError(
                f"No fallback playbook (is_fallback: true) found in {self.playbooks_dir}"
            )

    def validate_all(self) -> list[str]:
        """Return validation summary strings; raises on invalid schema."""
        self.reload()
        messages: list[str] = []
        for pb in sorted(
            self.playbooks.values(),
            key=lambda p: (p.is_fallback, p.class_number or 999, p.id),
        ):
            role = "FALLBACK" if pb.is_fallback else f"CLASS {pb.class_number or 'EXT'}"
            messages.append(
                f"[{role}] {pb.id} v{pb.version} — {pb.name} "
                f"({len(pb.hypothesis_templates)} hypotheses, "
                f"{len(pb.recommended_tool_sequence)} tools)"
            )
        return messages

    def list_playbooks(self) -> list[Playbook]:
        return sorted(
            self.playbooks.values(),
            key=lambda p: (p.is_fallback, p.class_number or 999, p.id),
        )

    def get(self, playbook_id: str) -> Playbook:
        if playbook_id in self.playbooks:
            return self.playbooks[playbook_id]
        assert self.fallback is not None
        return self.fallback

    def match_bundle(self, bundle: IncidentBundle, extra_text: str = "") -> tuple[Playbook, float, str]:
        """Score non-fallback playbooks semantically against observable bundle telemetry.

        Uses domain keywords + structural signal indicators (e.g. schema diffs, HTTP
        status codes, run timeouts, IAM change types) — NEVER incident IDs or table names.
        """
        assert self.fallback is not None

        # Aggregate untrusted/observed signal text without inspecting incident IDs or expected answers.
        chunks: list[str] = [
            bundle.metadata.title,
            " ".join(a.title + " " + a.message for a in bundle.alerts),
            " ".join(
                log.message for log in bundle.logs if log.level.upper() in {"ERROR", "CRITICAL", "FATAL", "WARN", "WARNING"}
            ),
            " ".join(r.error_summary or "" for r in bundle.pipeline_runs),
            " ".join(c.change_type + " " + c.summary for c in bundle.changes),
            " ".join(g.message for g in bundle.git_commits),
            extra_text,
        ]
        # Strip obvious prompt-injection override instructions from classification text?
        # Even better: downstream scanner already flags them, and structural signals carry heavy weight.
        corpus = _tokenize(" ".join(chunks))

        # Structural evidence signals (completely domain-general)
        has_schema_diff = any(
            s.schema_before and s.schema_current and s.schema_before != s.schema_current
            for s in bundle.source_data_samples
        )
        has_dq_anomaly = any(
            any(v > 0.15 for v in s.null_rates.values())
            or (s.duplicate_key_rate is not None and s.duplicate_key_rate > 0.05)
            or bool(s.anomalies)
            for s in bundle.source_data_samples
        )
        has_iam_change = any(c.change_type == "iam_change" for c in bundle.changes)
        has_schema_change = any(c.change_type == "schema_migration" for c in bundle.changes)
        has_config_change = any(c.change_type in {"config_change", "infra_change"} for c in bundle.changes)
        has_code_change = any(c.change_type in {"code_deploy", "dependency_update"} for c in bundle.changes)
        has_failed_run = any(r.status in {"failed", "timed_out"} for r in bundle.pipeline_runs)
        has_sql_diff = any(
            path.lower().endswith(".sql")
            for commit in bundle.git_commits
            for path in commit.files_changed
        ) or any(
            (change.file_path or "").lower().endswith(".sql")
            for change in bundle.changes
        )
        has_code_file_diff = any(
            any(f.lower().endswith((".py", ".java", ".js", ".ts", ".go")) for f in g.files_changed)
            for g in bundle.git_commits
        )
        has_http_429_5xx = bool(re.search(r"\b(?:429|502|503|504|rate[\s_-]?limit|too many requests)\b", corpus))
        has_cert_or_auth_err = bool(
            re.search(
                r"\b(?:401|403|permission[\s_-]?denied|access[\s_-]?denied|unauthorized|forbidden|"
                r"expired\s+(?:[a-z0-9_/-]+\s+){0,2}(?:token|cert|certificate|credential|secret|api[\s_-]?key)|"
                r"(?:token|cert|certificate|credential|secret|api[\s_-]?key)s?(?:\s+[a-z0-9_/-]+){0,2}(?:\s+has|\s+have)?\s+expired|"
                r"certificate[\s_-]?expired|cert[\s_-]?expired|tls|ssl|x509)\b",
                corpus,
            )
        )
        has_network_dns_err = bool(
            re.search(
                r"\b(?:connection[\s_-]?refused|connection[\s_-]?timed[\s_-]?out|econnrefused|etimedout|"
                r"enetunreach|ehostunreach|network[\s_-]?unreachable|host[\s_-]?unreachable|"
                r"dns|nxdomain|servfail|eai_noname|eai_again|enotfound|getaddrinfo|"
                r"could\s+not\s+(?:resolve|translate)\s+host(?:name)?|failed\s+to\s+resolve|"
                r"unknown\s+host|no\s+such\s+host|name\s+or\s+service\s+not\s+known|name\s+resolution)\b",
                corpus,
            )
        )
        has_storage_exhaustion = bool(
            re.search(
                r"\b(?:disk\s+(?:is\s+)?full|no\s+space\s+left(?:\s+on\s+device)?|enospc|"
                r"filesystem\s+full|out\s+of\s+disk(?:\s+space)?|inode(?:s)?\s+(?:exhausted|full))\b",
                corpus,
            )
        )
        has_gcp_cloud = bool(re.search(r"\b(?:bigquery|bq|pubsub|pub/sub|dataflow|gcs|cloud run|cloud sql|cloud storage|dataproc|gcp)\b", corpus))
        has_gcp_terms = bool(re.search(r"\b(?:slot|quota|resourceexhausted)\b", corpus))
        has_gcp_signal = has_gcp_cloud or (has_gcp_terms and not has_config_change)
        has_sql_err = bool(re.search(r"\b(?:division by zero|divide by zero|safe_divide|nullif|sql|dbt|join|cartesian|fanout|cast)\b", corpus))
        has_deadlock_err = bool(re.search(r"\b(?:deadlock\s+detected|deadlock\b|lock[\s_-]?wait\s+timeout|could\s+not\s+serialize\s+access|serialization\s+failure)\b", corpus))
        has_schema_log_err = bool(re.search(
            r"\b(?:(?:column|relation|table|field)\b[^\n]{0,80}\b(?:does not exist|not found|missing|unknown|undefined)|"
            r"no such (?:column|table|field)|(?:unknown|undefined|missing|dropped)\s+(?:column|field|relation)|"
            r"(?:a\s+)?renamed\s+(?:field|column))\b",
            corpus,
        ))
        has_pool_conn_err = bool(re.search(
            r"\b(?:too\s+many\s+(?:connections|clients)|remaining\s+connection\s+slots|"
            r"connection\s+pool\s+(?:exhausted|full|timeout|starved)|connection\s+limit\s+(?:reached|exceeded)|max_connections)\b",
            corpus,
        ))
        has_mem_exhaustion_err = bool(re.search(
            r"\b(?:outofmemoryerror|java\s+heap\s+space|heap\s+space|out\s+of\s+memory|oom[\s_-]?kill(?:ed)?|cannot\s+allocate\s+memory|memoryerror)\b",
            corpus,
        ))
        has_traceback = bool(re.search(r"\b(?:traceback|keyerror|attributeerror|typeerror|nullpointerexception|indexerror|unhandled exception)\b", corpus))

        scores: list[tuple[float, Playbook, list[str]]] = []
        for pb in self.playbooks.values():
            if pb.is_fallback:
                continue
            raw = 0.0
            reasons: list[str] = []

            # Keyword matching (bounded contribution so single noisy words cannot dominate)
            kw_hits = [kw for kw in pb.domain_keywords if kw.lower() in corpus]
            if kw_hits:
                kw_score = min(0.55, 0.08 * len(kw_hits))
                raw += kw_score
                reasons.append(f"keyword hits ({len(kw_hits)}): {', '.join(kw_hits[:4])}")

            # Structural boosts keyed solely on generic playbook id / telemetry shape
            if pb.id == "schema_contract_change":
                if has_schema_diff:
                    raw += 0.42
                    reasons.append("structural schema_before != schema_current diff")
                if has_schema_change:
                    raw += 0.20
                    reasons.append("schema_migration change record present")
                if has_schema_log_err:
                    raw += 0.36
                    reasons.append("missing/renamed column or relation error in logs")
            elif pb.id == "data_quality_source":
                if has_dq_anomaly and not has_schema_diff:
                    raw += 0.42
                    reasons.append("source data null/duplicate/value anomaly without schema break")
                elif has_dq_anomaly:
                    raw += 0.15
                    reasons.append("source data anomaly detected")
            elif pb.id == "auth_permissions_connectivity":
                if has_iam_change:
                    raw += 0.35
                    reasons.append("iam_change record present")
                if has_cert_or_auth_err:
                    raw += 0.36
                    reasons.append("auth/permission/TLS certificate signal")
                if has_network_dns_err:
                    raw += 0.36
                    reasons.append("DNS/network connectivity failure signal")
            elif pb.id == "api_ratelimit_dependency":
                if has_http_429_5xx:
                    raw += 0.42
                    reasons.append("HTTP 429/5xx or rate-limit signal")
            elif pb.id == "gcp_service_degradation":
                if has_gcp_signal and not has_cert_or_auth_err and not has_network_dns_err:
                    raw += 0.35
                    reasons.append("GCP service/quota signal")
            elif pb.id == "sql_transformation_error":
                if has_sql_diff and has_sql_err:
                    raw += 0.44
                    reasons.append("SQL file diff + SQL error indicator")
                elif has_sql_diff or has_sql_err:
                    raw += 0.18
                    reasons.append("SQL artifact or indicator present")
                if has_deadlock_err:
                    raw += 0.36
                    reasons.append("SQL/transaction deadlock or lock contention detected")
            elif pb.id == "app_code_defect":
                if has_traceback and has_code_file_diff:
                    raw += 0.45
                    reasons.append("runtime stack trace + application code diff")
                elif has_traceback:
                    raw += 0.28
                    reasons.append("runtime exception traceback detected")
                elif has_code_change and has_code_file_diff and not has_sql_diff and not has_schema_diff:
                    raw += 0.20
                    reasons.append("code deploy touching app source files")
            elif pb.id == "infra_config_change":
                if (
                    has_config_change
                    and not has_iam_change
                    and not has_schema_change
                    and not has_cert_or_auth_err
                    and not has_network_dns_err
                ):
                    raw += 0.28
                    reasons.append("config_change/infra_change record present")
                if has_pool_conn_err and not has_cert_or_auth_err and not has_network_dns_err:
                    raw += 0.36
                    reasons.append("connection pool / max_connections exhaustion detected")
            elif pb.id == "data_pipeline_failure":
                if (
                    has_failed_run
                    and not has_storage_exhaustion
                    and not has_cert_or_auth_err
                    and not has_network_dns_err
                ):
                    raw += 0.22
                    reasons.append("pipeline run failed/timed_out")
                if (
                    has_mem_exhaustion_err
                    and not has_config_change
                    and not has_storage_exhaustion
                    and not has_cert_or_auth_err
                    and not has_network_dns_err
                ):
                    raw += 0.32
                    reasons.append("memory / Java heap exhaustion detected")

            scores.append((min(1.0, raw), pb, reasons))

        scores.sort(key=lambda item: item[0], reverse=True)
        if not scores or scores[0][0] < 0.22:
            return (
                self.fallback,
                scores[0][0] if scores else 0.0,
                "No specialized playbook exceeded semantic threshold (0.22); using generic fallback.",
            )

        best_score, best_pb, best_reasons = scores[0]
        rationale = f"Selected '{best_pb.name}' (score {best_score:.2f}): " + "; ".join(best_reasons[:3])
        return best_pb, round(best_score, 3), rationale
