"""Bounded read-only tool selection from the current investigation results."""

from __future__ import annotations

import re

from sentinelrca.guardrails.injection_scanner import fence_untrusted
from sentinelrca.orchestrator.stages.hypothesis_checks import hypothesis_checks
from sentinelrca.orchestrator.state import InvestigationState

_TOOL_SOURCES = {
    "list_alerts": "alert",
    "query_logs": "log",
    "get_metrics": "metric",
    "get_run_metadata": "run_metadata",
    "get_change_history": "change",
    "get_lineage_graph": "lineage",
    "read_config": "config",
    "sample_source_data": "source_data",
    "git_log_readonly": "git_log",
    "git_diff_readonly": "git_diff",
    "read_repo_file": "repo_file",
    "search_past_incidents": "past_incident",
}
_OBSERVE_TOOLS = {"list_alerts", "get_run_metadata", "get_lineage_graph", "get_change_history", "sample_source_data"}
_MAX_PLANNER_REQUESTS = 3
ToolChoice = tuple[str, tuple[tuple[str, str | int], ...]]

_FEEDBACK_SOURCE_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\blogs?\b", re.I), "query_logs", "log"),
    (re.compile(r"\b(?:metrics?|cpu|memory|latency|throughput)\b", re.I), "get_metrics", "metric"),
    (re.compile(r"\b(?:configs?|configuration|yaml|env|settings?)\b", re.I), "read_config", "config"),
    (re.compile(r"\b(?:changes?|deploys?|deployments?|iam)\b", re.I), "get_change_history", "change"),
    (re.compile(r"\b(?:git|commits?|diffs?)\b", re.I), "git_diff_readonly", "git_diff"),
    (re.compile(r"\b(?:runs?|jobs?|pipelines?|executions?)\b", re.I), "get_run_metadata", "run_metadata"),
    (re.compile(r"\b(?:lineage|dependency|dependencies|upstream|downstream)\b", re.I), "get_lineage_graph", "lineage"),
    (re.compile(r"\b(?:data|source|schemas?|rows?|nulls?)\b", re.I), "sample_source_data", "source_data"),
    (re.compile(r"\b(?:past|history|historical|previous)\b", re.I), "search_past_incidents", "past_incident"),
)
_FEEDBACK_STOPWORDS = frozenset({
    "about", "additional", "all", "also", "and", "any", "are", "available", "between",
    "change", "changes", "check", "compare", "config", "configs", "configuration", "confirm",
    "data", "diff", "diffs", "double", "evidence", "find", "for", "from", "gather", "git",
    "history", "if", "in", "inspect", "into", "investigate", "job", "jobs", "lineage",
    "log", "logs", "look", "metric", "metrics", "more", "new", "note", "please", "previous",
    "record", "records", "review", "run", "runs", "search", "see", "source", "telemetry",
    "that", "the", "there", "these", "this", "verify", "was", "were", "whether", "with",
})


def parse_feedback_requests(feedback: str | None) -> tuple[list[tuple[str, str]], list[str]]:
    """Extract requested (tool, source_type) pairs and search qualifiers from reviewer feedback."""
    if not feedback or not feedback.strip():
        return [], []
    requested: list[tuple[str, str]] = []
    seen_tools: set[str] = set()
    for pattern, tool_name, source_type in _FEEDBACK_SOURCE_PATTERNS:
        if pattern.search(feedback) and tool_name not in seen_tools:
            seen_tools.add(tool_name)
            requested.append((tool_name, source_type))
    qualifiers: list[str] = []
    for tok in re.findall(r"[a-zA-Z0-9_.-]{3,}", feedback.lower()):
        if tok not in _FEEDBACK_STOPWORDS and tok not in qualifiers:
            qualifiers.append(tok)
    return requested, qualifiers[:4]


def gather_evidence(state: InvestigationState, missing: list[str]) -> None:
    assert state.playbook is not None and state.detection is not None
    origin = state.detection.first_affected_component
    allowed = {tool["name"] for tool in state.registry.list_tools()}
    initial_log = ("query_logs", (("component", origin), ("limit", 25)))
    broader_log = ("query_logs", (("limit", 25),))
    tool_names = dict.fromkeys([*state.playbook.recommended_tool_sequence,
                               *(_TOOL_SOURCES if state.iteration else ())])
    targeted_sources = {source for source in _TOOL_SOURCES.values()
                        if any(re.search(rf"\b{source}\b", gap.lower()) for gap in missing)}
    for tool, source in _TOOL_SOURCES.items():
        if source in targeted_sources:
            tool_names.setdefault(tool)
    requested_from_feedback, feedback_qualifiers = parse_feedback_requests(state.human_feedback)
    requested_tools = {tool for tool, _ in requested_from_feedback}
    for tool, _ in requested_from_feedback:
        tool_names.setdefault(tool)
    candidates: list[ToolChoice] = []
    if "query_logs" in requested_tools and "query_logs" in allowed:
        for qual in feedback_qualifiers[:2]:
            candidates.append(("query_logs", (("keyword", qual), ("limit", 25))))
    for tool in tool_names:
        if tool not in allowed or (tool in _OBSERVE_TOOLS and tool not in requested_tools):
            continue
        if tool == "query_logs":
            candidates.append(initial_log)
            if state.iteration:
                candidates.append(broader_log)
        elif tool == "search_past_incidents":
            candidates.append((tool, (("query", state.playbook.name),)))
        else:
            candidates.append((tool, ()))
    candidates = list(dict.fromkeys(item for item in candidates if item not in state.attempted_investigation_tools))

    last_result = None
    plan_online = state.llm.provider != "offline" and not state.detection.is_false_alarm
    configurations = {tuple(tpl.metric_name_contains) for tpl in state.playbook.hypothesis_templates}
    while candidates:
        if state.budget_exceeded() or state.registry.calls_made >= state.registry.max_tool_calls:
            state.emit("investigate", "budget_warning", "Investigation budget reached; stopped selecting tools.")
            break

        items = [item for item in state.ledger.items if not item.injection_flagged]
        present = {item.source_type for item in items}
        critical = set(state.playbook.evidence_requirements.critical_sources) - present
        observations = {names: hypothesis_checks(state, names) for names in configurations}
        unresolved = [
            tpl for tpl in state.playbook.hypothesis_templates
            if not any(observations[tuple(tpl.metric_name_contains)].get(check)
                       for check in tpl.confirm_checks + tpl.refute_checks)
        ]
        sources_to_test = {source for tpl in unresolved for source in tpl.primary_sources} - present
        config_needed = "change" in present and "config" not in present

        def priority(
            candidate: ToolChoice,
            _present: set[str] = present,
            _critical: set[str] = critical,
            _config_needed: bool = config_needed,
            _sources_to_test: set[str] = sources_to_test,
            _requested_tools: set[str] = requested_tools,
        ) -> tuple[bool, bool, bool, bool, bool]:
            source = _TOOL_SOURCES.get(candidate[0])
            is_feedback_kw = candidate[0] == "query_logs" and any(k == "keyword" for k, _ in candidate[1])
            return (
                is_feedback_kw or candidate[0] in _requested_tools,
                source in targeted_sources and source not in _present,
                source in _critical,
                _config_needed and source == "config",
                source in _sources_to_test,
            )

        selected = max(candidates, key=priority)
        selected_source = _TOOL_SOURCES.get(selected[0], "unknown")
        is_feedback_kw = selected[0] == "query_logs" and any(k == "keyword" for k, _ in selected[1])
        if is_feedback_kw or selected[0] in requested_tools:
            reason = f"Reviewer feedback requested inspecting '{selected_source}' telemetry."
        elif selected_source in targeted_sources and selected_source not in present:
            reason = f"Targeted loop re-query for missing '{selected_source}' source."
        elif selected == broader_log:
            reason = f"Initial log query for '{origin}' returned 0 records; widening '{selected_source}' scope."
        elif selected_source in critical:
            reason = f"Playbook requires critical '{selected_source}' evidence before diagnosis."
        elif config_needed and selected_source == "config":
            reason = "Observed change/diff telemetry; checking runtime 'config' snapshot."
        elif selected_source in sources_to_test:
            reason = f"Untested candidate hypotheses depend on '{selected_source}' observations."
        else:
            reason = f"Collecting supplemental '{selected_source}' telemetry."

        # Give the model one decision at a time. Its choice is an index into
        # bounded, prebuilt tool arguments rather than an arbitrary tool call.
        remaining_model_calls = state.settings.max_llm_calls - state.llm.usage.attempted_calls
        if plan_online and state.planner_requests < _MAX_PLANNER_REQUESTS and remaining_model_calls > 2:
            state.planner_requests += 1
            context_items = (
                [item for item in items if item.evidence_id in last_result["evidence_ids"]][:6]
                if last_result else items[-6:]
            )
            plan = state.consult_model("adaptive_tool_plan", {
                "first_affected_component": origin,
                "alerted_components": state.detection.alerted_components,
                "playbook": state.playbook.id,
                "targeted_missing_evidence": missing,
                "missing_critical_sources": sorted(critical),
                "untested_hypotheses": [tpl.statement.format(
                    first_component=origin,
                    alerted_component=next(iter(state.detection.alerted_components), origin),
                ) for tpl in unresolved],
                "human_feedback": state.human_feedback,
                "last_result": last_result,
                "choices": [{"id": index, "tool": tool, "args": dict(args)}
                            for index, (tool, args) in enumerate(candidates)],
                "fenced_evidence": "\n".join(
                    fence_untrusted(item.content[:600], item.source_type, item.evidence_id)
                    for item in context_items
                ),
            })
            choice = plan.get("choice") if plan else None
            if type(choice) is int and 0 <= choice < len(candidates):
                selected = candidates[choice]
                selected_source = _TOOL_SOURCES.get(selected[0], "unknown")
                reason = f"Model chose '{selected_source}' ({selected[0]}) based on prior evidence."
            else:
                plan_online = False
        if state.budget_exceeded():
            state.emit("investigate", "budget_warning", "Investigation budget reached during tool selection.")
            break

        tool, args = selected
        candidates.remove(selected)
        state.attempted_investigation_tools.add(selected)
        state.emit("investigate", "tool_selected", f"Selected {tool} ({selected_source}). {reason}", {
            "selected_tool": tool,
            "source_type": selected_source,
            "arguments": dict(args),
            "reason": reason,
            "previous_result": last_result,
        })
        previous_ids = {item.evidence_id for item in state.ledger.items}
        result = state.registry.call(tool, **dict(args))
        ids = result.get("evidence_ids", [])
        last_result = {
            "tool": tool, "status": result.get("status"), "count": result.get("count", 0),
            "evidence_ids": ids, "new_evidence_ids": [item for item in ids if item not in previous_ids],
        }
        # A local lookup that found no worker logs justifies widening the
        # search even before diagnosis asks for another pass.
        if (selected == initial_log and not ids and broader_log not in candidates
                and broader_log not in state.attempted_investigation_tools):
            candidates.append(broader_log)
