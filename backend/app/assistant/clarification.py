import re
from pydantic import BaseModel, Field

from app.db.models.task import TaskEvent

MAX_CLARIFICATION_ROUNDS = 3

_CANCEL_RE = re.compile(
    r"^(?:"
    r"cancel(?:\s+(?:it|this|task))?|"
    r"never\s*mind|"
    r"stop(?:\s+(?:it|this))?|"
    r"forget\s+it|"
    r"abort|"
    r"baad\s+dao|"
    r"bad\s+dao|"
    r"thak|"
    r"cancel\s+koro|"
    r"বাদ\s*দাও|"
    r"থাক|"
    r"বাতিল(?:\s*করো)?"
    r")[\s.!?]*$",
    re.IGNORECASE,
)

_CLARIFICATION_SPLIT_RE = re.compile(r"\n\nUser clarification:", re.IGNORECASE)


class ClarificationTurn(BaseModel):
    question: str | None = None
    answer: str


class ClarificationState(BaseModel):
    original_instruction: str
    qa_history: list[ClarificationTurn] = Field(default_factory=list)
    rounds_used: int = 0
    language: str = "en"


def is_cancel_phrase(text: str) -> bool:
    return bool(_CANCEL_RE.match((text or "").strip()))


def extract_original_instruction(instruction: str) -> str:
    parts = _CLARIFICATION_SPLIT_RE.split(instruction or "", maxsplit=1)
    return parts[0].strip()


def build_clarification_state(
    task_instruction: str,
    events: list[TaskEvent],
    fallback_language: str = "en",
) -> ClarificationState:
    original = extract_original_instruction(task_instruction)
    language = fallback_language or "en"
    pending_question: str | None = None
    qa_history: list[ClarificationTurn] = []

    for ev in events:
        details = ev.details_json if isinstance(ev.details_json, dict) else {}
        if ev.event_type == "task.received":
            if details.get("language"):
                language = str(details["language"])
            if details.get("original_instruction"):
                original = str(details["original_instruction"]).strip()
        elif ev.event_type == "task.clarification_requested":
            q = details.get("question")
            if q:
                pending_question = str(q).strip()
        elif ev.event_type == "task.clarified":
            if details.get("cancelled"):
                continue
            ans = str(details.get("answer") or "").strip()
            if ans:
                qa_history.append(ClarificationTurn(question=pending_question, answer=ans))
                pending_question = None

    return ClarificationState(
        original_instruction=original,
        qa_history=qa_history,
        rounds_used=len(qa_history),
        language=language,
    )


def compose_clarified_instruction(state: ClarificationState) -> str:
    lines = [state.original_instruction.strip()]
    for turn in state.qa_history:
        lines.append(f"User clarification: {turn.answer.strip()}")
    return "\n\n".join(part for part in lines if part)
