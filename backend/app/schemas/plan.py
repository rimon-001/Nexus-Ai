from pydantic import BaseModel, Field
from app.schemas.task import RiskLevel


class PlanStep(BaseModel):
    step_id: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=500)
    tool_id: str = Field(min_length=1, max_length=128)
    arguments: dict = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    expected_result: str = Field(min_length=1, max_length=500)
    risk_level: RiskLevel = RiskLevel.LOW


class ExecutionPlan(BaseModel):
    objective: str = Field(min_length=1, max_length=500)
    plan_version: int = 1
    steps: list[PlanStep] = Field(default_factory=list, max_length=20)
    requires_clarification: bool = False
    clarification_question: str | None = None
