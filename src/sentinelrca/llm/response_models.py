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


def adaption_response_schema(prompt_name: str) -> dict:
    if prompt_name == "diagnose_rca":
        return ModelDiagnosis.model_json_schema()
    if prompt_name == "adaptive_tool_plan":
        return ToolChoice.model_json_schema()
    schema = RemediationProposal.model_json_schema()
    properties = schema["properties"]
    for field in ("applied", "label", "impacted_components"):
        del properties[field]
    for field in properties.values():
        field.pop("default", None)
    schema["required"] = list(properties)
    schema["additionalProperties"] = False
    return schema
