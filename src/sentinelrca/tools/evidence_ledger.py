"""Append-only EvidenceLedger with automatic secret redaction and injection scanning."""

from __future__ import annotations

import hashlib

from sentinelrca.guardrails.injection_scanner import PromptInjectionScanner, fence_untrusted
from sentinelrca.guardrails.secret_redactor import SecretRedactor
from sentinelrca.models.package import EvidenceItem, MetricReadings


class EvidenceLedger:
    """Single source of truth for all evidence retrieved during an investigation."""

    def __init__(self, redactor: SecretRedactor, injection_scanner: PromptInjectionScanner) -> None:
        self.redactor = redactor
        self.injection_scanner = injection_scanner
        self._items: list[EvidenceItem] = []
        self._by_key: dict[tuple[str, str], EvidenceItem] = {}

    @property
    def items(self) -> list[EvidenceItem]:
        return list(self._items)

    def record(
        self,
        *,
        source_type: str,
        source_ref: str,
        content: str,
        timestamp: str | None = None,
        component: str | None = None,
        untrusted: bool = True,
        metric_readings: MetricReadings | None = None,
    ) -> EvidenceItem:
        dedup_key = (source_type, source_ref)
        if dedup_key in self._by_key:
            return self._by_key[dedup_key]

        redacted_content, red_report = self.redactor.redact_text(content)
        ev_id = f"EV-{len(self._items) + 1:03d}"
        flags = self.injection_scanner.scan(redacted_content, ev_id, source_ref) if untrusted else []
        sha256 = hashlib.sha256(redacted_content.encode("utf-8")).hexdigest()[:16]

        item = EvidenceItem(
            evidence_id=ev_id,
            source_type=source_type,
            source_ref=source_ref,
            timestamp=timestamp,
            component=component,
            content=redacted_content,
            sha256=sha256,
            redactions_applied=red_report.total_redactions,
            injection_flagged=bool(flags),
            untrusted=untrusted,
            metric_readings=metric_readings,
        )
        self._items.append(item)
        self._by_key[dedup_key] = item
        return item

    def get(self, evidence_id: str) -> EvidenceItem | None:
        for item in self._items:
            if item.evidence_id == evidence_id:
                return item
        return None

    def find_by_source(self, source_type: str, component: str | None = None) -> list[EvidenceItem]:
        out = [ev for ev in self._items if ev.source_type == source_type]
        if component:
            out = [ev for ev in out if ev.component == component]
        return out

    def format_for_llm(self, max_items: int = 40) -> str:
        """Render redacted evidence fenced as untrusted data blocks for LLM consumption."""
        blocks: list[str] = []
        for item in self._items[:max_items]:
            header = f"[{item.evidence_id} | source={item.source_type} | ref={item.source_ref} | component={item.component or 'n/a'} | ts={item.timestamp or 'n/a'}]"
            body = f"{header}\n{item.content[:1500]}"
            blocks.append(fence_untrusted(body, item.source_type, item.evidence_id))
        return "\n\n".join(blocks)
