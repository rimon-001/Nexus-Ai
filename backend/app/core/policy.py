import hashlib
import json
from typing import Any, Iterable

from app.schemas.task import RiskLevel

TOOL_RISK_POLICY: dict[str, RiskLevel] = {
    "filesystem.read_text": RiskLevel.LOW,
    "filesystem.list_dir": RiskLevel.LOW,
    "web.search": RiskLevel.LOW,
    "memory.search_notes": RiskLevel.LOW,
    "memory.save_note": RiskLevel.MEDIUM,
    "filesystem.create_text": RiskLevel.MEDIUM,
    "filesystem.append_text": RiskLevel.MEDIUM,
    "device.open_url": RiskLevel.MEDIUM,
    "device.call": RiskLevel.HIGH,
    "device.sms": RiskLevel.HIGH,
}


def get_authoritative_risk(tool_id: str, tool_default: RiskLevel | None = None) -> RiskLevel:
    if tool_id in TOOL_RISK_POLICY:
        return TOOL_RISK_POLICY[tool_id]
    return tool_default or RiskLevel.HIGH


def _extract_step_fields(step: Any) -> dict[str, Any]:
    if isinstance(step, dict):
        return {
            "step_key": step.get("step_key") or step.get("step_id"),
            "tool_id": step["tool_id"],
            "arguments": step.get("arguments") or step.get("arguments_json") or {},
            "depends_on": list(step.get("depends_on") or step.get("depends_on_json") or []),
            "description": step.get("description", ""),
        }
    return {
        "step_key": getattr(step, "step_key", None) or getattr(step, "step_id"),
        "tool_id": step.tool_id,
        "arguments": getattr(step, "arguments_json", None)
        if hasattr(step, "arguments_json")
        else getattr(step, "arguments", {}),
        "depends_on": list(
            getattr(step, "depends_on_json", None)
            if hasattr(step, "depends_on_json")
            else getattr(step, "depends_on", [])
        ),
        "description": getattr(step, "description", ""),
    }


def requires_user_approval(steps: Iterable[Any], registry: Any) -> bool:
    step_list = list(steps)
    if not step_list:
        return True
    for step in step_list:
        fields = _extract_step_fields(step)
        tool = registry.get(fields["tool_id"])
        tool_default = tool.risk_level if tool else None
        risk = get_authoritative_risk(fields["tool_id"], tool_default)
        if risk != RiskLevel.LOW:
            return True
    return False


def compute_approval_hash(
    steps: Iterable[Any],
    *,
    task_id: str | None = None,
    user_id: str | None = None,
    device_id: str | None = None,
    execution_mode: str | None = None,
    plan_version: int | None = None,
) -> str:
    canonical_steps = []
    for step in steps:
        fields = _extract_step_fields(step)
        canonical_steps.append(
            {
                "step_key": fields["step_key"],
                "tool_id": fields["tool_id"],
                "arguments": fields["arguments"],
                "depends_on": sorted(fields["depends_on"]),
            }
        )
    canonical_steps.sort(key=lambda item: str(item["step_key"]))
    has_context = any(
        v is not None for v in (task_id, user_id, device_id, execution_mode, plan_version)
    )
    if has_context:
        payload: Any = {
            "context": {
                "task_id": str(task_id) if task_id is not None else None,
                "user_id": str(user_id) if user_id is not None else None,
                "device_id": str(device_id) if device_id is not None else None,
                "execution_mode": execution_mode or "supervised",
                "plan_version": int(plan_version) if plan_version is not None else 1,
            },
            "steps": canonical_steps,
        }
    else:
        payload = canonical_steps
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_task_approval_hash(
    task: Any,
    steps: Iterable[Any],
    *,
    execution_mode: str | None = None,
) -> str:
    return compute_approval_hash(
        steps,
        task_id=str(getattr(task, "id", "")),
        user_id=getattr(task, "user_id", None),
        device_id=getattr(task, "device_id", None),
        execution_mode=execution_mode or "supervised",
        plan_version=getattr(task, "plan_version", 1) or 1,
    )


def build_confirmation_summary(steps: Iterable[Any], registry: Any) -> list[dict[str, Any]]:
    summaries = []
    for step in steps:
        fields = _extract_step_fields(step)
        tool = registry.get(fields["tool_id"])
        risk = get_authoritative_risk(fields["tool_id"], tool.risk_level if tool else None)
        args = fields["arguments"] or {}
        entry: dict[str, Any] = {
            "step_key": fields["step_key"],
            "tool_id": fields["tool_id"],
            "risk_level": risk.value,
            "description": fields["description"],
        }
        for key in ("phone_number", "message", "url", "path", "title"):
            if key in args:
                entry[key] = args[key]
        summaries.append(entry)
    return summaries
