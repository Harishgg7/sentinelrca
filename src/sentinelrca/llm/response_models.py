"""Structured output contracts for model-assisted investigation."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinelrca.models.package import RemediationProposal


class ModelCitation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_id: str
    line: int = Field(strict=True, ge=1)


class ModelFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["root_cause", "propagation", "symptom"]
    component: str = Field(min_length=1)
    description: str = Field(min_length=1)
    citations: list[ModelCitation] = Field(min_length=1, max_length=8)


class ModelDiagnosis(BaseModel):
    model_config = ConfigDict(extra="forbid")
    causal_chain: list[ModelFinding] = Field(min_length=1, max_length=6)


class ToolChoice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    choice: int | None


def _enforce_strict_object_schema(node: dict) -> None:
    if node.get("type") == "object" and isinstance(node.get("properties"), dict):
        props = node["properties"]
        for prop_schema in props.values():
            if isinstance(prop_schema, dict):
                prop_schema.pop("default", None)
                _enforce_strict_object_schema(prop_schema)
        node["required"] = list(props)
        node["additionalProperties"] = False
    for key in ("items",):
        if isinstance(node.get(key), dict):
            _enforce_strict_object_schema(node[key])
    for key in ("anyOf", "oneOf", "allOf"):
        if isinstance(node.get(key), list):
            for sub in node[key]:
                if isinstance(sub, dict):
                    _enforce_strict_object_schema(sub)


def adaption_response_schema(prompt_name: str) -> dict:
    if prompt_name == "diagnose_rca":
        return ModelDiagnosis.model_json_schema()
    if prompt_name == "adaptive_tool_plan":
        return ToolChoice.model_json_schema()
    schema = RemediationProposal.model_json_schema()
    properties = schema["properties"]
    for field in ("applied", "label", "impacted_components"):
        del properties[field]
    _enforce_strict_object_schema(schema)
    for def_schema in schema.get("$defs", {}).values():
        if isinstance(def_schema, dict):
            _enforce_strict_object_schema(def_schema)
    return schema
