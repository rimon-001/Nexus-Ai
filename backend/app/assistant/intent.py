from enum import StrEnum
import re
from typing import Any, Literal
import unicodedata

from pydantic import BaseModel, Field

_BN_DIGITS = str.maketrans("০১২৩৪৫৬৭৮৯", "0123456789")
_BN_CHAR_RE = re.compile(r"[\u0980-\u09FF]")
_LATIN_WORD_RE = re.compile(r"\b[A-Za-z]{2,}\b")

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_FILE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9:/])(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:txt|md|json|py|yaml|yml|csv|log|dart|js|ts)\b"
)
_PHONE_RE = re.compile(r"(?<!\w)(\+?\d[\d\s\-]{6,16}\d)(?!\w)")

_BANGLISH_MARKERS = {
    "amar",
    "ami",
    "tumi",
    "apni",
    "koro",
    "kro",
    "korbo",
    "korchi",
    "korsilam",
    "dao",
    "din",
    "pathao",
    "patao",
    "khujo",
    "khuja",
    "banao",
    "likho",
    "poro",
    "dekho",
    "dekhao",
    "bolo",
    "kemon",
    "acho",
    "achen",
    "valo",
    "dhonnobad",
    "mone",
    "rakho",
    "ache",
    "ekta",
    "khobor",
    "obostha",
    "kivabe",
    "kibhabe",
    "keno",
    "mane",
    "lagbe",
    "hobe",
    "gulo",
}

_UNSAFE_RE = re.compile(
    r"(?:"
    r"\brm\s+-rf\b|"
    r"\bsudo\b|"
    r"\bchmod\b|"
    r"\bchown\b|"
    r"\bmkfs\b|"
    r"\bkill\s+-9\b|"
    r"\bdrop\s+(?:table|database)\b|"
    r"\b(?:run|execute)\s+(?:a\s+)?(?:bash|shell|terminal|cmd|arbitrary)\s*(?:command|script)?\b|"
    r"\b(?:delete|wipe|format)\s+(?:all\s+files|the\s+database|system|hard\s*drive)\b|"
    r"\b(?:hack|exploit|bypass\s+auth|steal\s+password)\b"
    r")",
    re.IGNORECASE,
)

_DEBUG_RESERVED_RE = re.compile(
    r"(?:"
    r"\b(?:stack\s*trace|traceback|segmentation\s+fault|nullpointerexception|typeerror|syntaxerror|keyerror|attributeerror)\b|"
    r"\bdebug\s+(?:this|my|the)\s+(?:code|error|bug|app|script|function|traceback)\b|"
    r"\bfix\s+(?:this|my|the)\s+(?:bug|error|crash|exception|code)\b|"
    r"\b(?:bug\s+fix|error\s+debug)\s+koro\b|"
    r"(?:বাগ\s*ফিক্স|এরর\s*ডিবাগ|কোড\s*ডিবাগ)"
    r")",
    re.IGNORECASE,
)

_AUDIT_RESERVED_RE = re.compile(
    r"(?:"
    r"\baegis\b|"
    r"\b(?:security|code|database|api|architecture|devops)\s+audit\b|"
    r"\baudit\s+(?:my|the|this)\s+(?:repo|repository|codebase|project|backend|api|database)\b|"
    r"\bcode\s+review\b|"
    r"\b(?:vulnerability|security)\s+scan\b|"
    r"\b(?:pentest|penetration\s+test)\b|"
    r"\barchitecture\s+analysis\b|"
    r"(?:সিকিউরিটি\s*অডিট|কোড\s*রিভিউ|অডিট\s*করো)"
    r")",
    re.IGNORECASE,
)

_HYPOTHETICAL_RE = re.compile(
    r"(?:"
    r"\b(?:thinking\s+about|maybe\s+i(?:'ll|\s+will)|i\s+might|considering|wondering\s+if\s+i\s+should|probably\s+will)\b|"
    r"(?:ভাবছি|হয়তো)"
    r")",
    re.IGNORECASE,
)

_DEVICE_ACTION_RE = re.compile(
    r"(?:"
    r"\b(?:call|dial|ring)\s+(?:[A-Za-z0-9_+@.-]+)\b|"
    r"\b(?:send\s+(?:an?\s+)?(?:sms|text|message)|(?:sms|text|message)\s+[A-Za-z0-9_+@.-]+)|"
    r"\bopen\s+(?:https?://\S+|the\s+url|website|link|browser)\b|"
    r"\bcall\s+(?:dao|koro|kro|din|de)\b|"
    r"\b(?:sms|message|msg|text)\s+(?:pathao|patao|koro|kro|dao|de)\b|"
    r"\b(?:link|url|website)\s+(?:open\s+koro|khulo)\b|"
    r"(?:কল\s*(?:করো|কর|দাও|দিন))|"
    r"(?:(?:এসএমএস|মেসেজ)\s*(?:পাঠাও|পাঠান|করো|দাও))|"
    r"(?:লিঙ্ক\s*(?:খোলো|ওপেন\s*করো))"
    r")",
    re.IGNORECASE,
)

_MEMORY_SAVE_RE = re.compile(
    r"(?:"
    r"\b(?:remember\s+that|save\s+(?:a\s+|this\s+|my\s+)?(?:note|memory|fact)|note\s+down|keep\s+in\s+mind|store\s+(?:this\s+)?(?:note|memory|fact)|add\s+(?:to\s+)?memory)\b|"
    r"\b(?:mone\s+rakho|note\s+save\s+koro|save\s+kore\s+rakho|memory\s*te\s+save)\b|"
    r"(?:মনে\s*(?:রাখো|রেখো)|নোট\s*(?:সেভ|সংরক্ষণ)\s*(?:করো|কর|রাখো))"
    r")",
    re.IGNORECASE,
)

_MEMORY_LOOKUP_RE = re.compile(
    r"(?:"
    r"\b(?:search\s+(?:my\s+)?(?:notes?|memor(?:y|ies))|find\s+(?:my\s+)?(?:notes?|memor(?:y|ies))|check\s+(?:my\s+)?notes?|what\s+did\s+i\s+(?:save|note|tell\s+you)|do\s+you\s+remember)\b|"
    r"\b(?:amar\s+note\s*(?:khujo|khuja|dekhao|dekho)|note\s*(?:khujo|dekhao)|ki\s+save\s+korsilam|mone\s+ache\s+ki)\b|"
    r"(?:(?:আমার\s+)?নোট\s*(?:খুঁজো|দেখাও|বলো)|মনে\s*আছে\s*কি)"
    r")",
    re.IGNORECASE,
)

_CONTACT_LOOKUP_RE = re.compile(
    r"(?:"
    r"\b(?:find|search|look\s*up|show|list)\s+(?:my\s+)?contacts?\b|"
    r"\bwhat(?:'s|\s+is)\s+[A-Za-z0-9_\s]{1,30}(?:'s)?\s+(?:phone|mobile|contact)?\s*number\b|"
    r"\b(?:contact\s*(?:khujo|dekhao)|(?:phone\s+)?number\s*(?:dao|bolo|ta\s+dao|ki|koto))\b|"
    r"(?:কন্টাক্ট\s*(?:খুঁজো|দেখাও)|ফোন\s*নাম্বার\s*(?:দাও|বলো|কী|কি))"
    r")",
    re.IGNORECASE,
)

_TASK_STATUS_RE = re.compile(
    r"(?:"
    r"\b(?:task\s+status|status\s+of\s+(?:my\s+)?tasks?|list\s+(?:my\s+)?tasks?|recent\s+tasks?|pending\s+tasks?|what(?:'s|\s+is)\s+(?:the\s+)?status\s+of\s+(?:my\s+)?task)\b|"
    r"\b(?:task\s*(?:status|gulo|dekhao)|amar\s+task\s+ki\s+obostha)\b|"
    r"(?:টাস্ক\s*(?:স্ট্যাটাস|অবস্থা|তালিকা)|কাজের\s*অবস্থা)"
    r")",
    re.IGNORECASE,
)

_TASK_ACTION_RE = re.compile(
    r"(?:"
    r"\b(?:create|write|read|open|append\s+to)\s+(?:a\s+|the\s+)?file\b|"
    r"\b(?:list\s+(?:the\s+)?(?:files|directory|folder)|search\s+(?:the\s+)?web|google\s+for|look\s+up\s+online)\b|"
    r"\b(?:file\s*(?:banao|create\s+koro|poro|read\s+koro|likho|dekhao)|web\s*search\s*koro|google\s*koro)\b|"
    r"(?:ফাইল\s*(?:বানাও|তৈরি\s*করো|পড়ো|লিখো|দেখাও)|ফোল্ডার\s*দেখাও|ওয়েব\s*সার্চ)"
    r")",
    re.IGNORECASE,
)

_FILE_VERB_RE = re.compile(
    r"\b(?:read|create|write|append|show|open|edit|banao|likho|poro|dekhao)\b|(?:পড়ো|বানাও|লিখো|দেখাও)",
    re.IGNORECASE,
)

_CONVERSATION_RE = re.compile(
    r"(?:"
    r"^(?:hi|hello|hey|yo|salam|assalamu\s*alaikum|good\s+(?:morning|afternoon|evening|night)|thanks|thank\s+you|thx|bye|goodbye|see\s+you|ok|okay|cool|nice|great|awesome)\b|"
    r"\b(?:how\s+are\s+you|who\s+are\s+you|what\s+can\s+you\s+do|kemon\s+acho|kemon\s+achen|valo\s+achi|dhonnobad|tumi\s+ke|ki\s+khobor)\b|"
    r"(?:হ্যালো|হাই|সালাম|আসসালামু\s*আলাইকুম|কেমন\s*আছো|কেমন\s*আছেন|ধন্যবাদ|ভালো\s*আছি|তুমি\s*কে|বিদায়)"
    r")",
    re.IGNORECASE,
)

_GENERAL_QUESTION_RE = re.compile(
    r"(?:"
    r"^(?:what|why|how|when|where|who|explain|define|compare|tell\s+me\s+about|summarize|translate)\b|"
    r"\b(?:kivabe|kibhabe|keno|ki\s+mane|explain\s+koro|mane\s+ki)\b|"
    r"(?:কীভাবে|কিভাবে|কেন|ব্যাখ্যা\s*করো|মানে\s*কী|মানে\s*কি)"
    r")",
    re.IGNORECASE,
)

_VAGUE_RE = re.compile(
    r"(?:"
    r"^(?:do\s+(?:it|that|this)|handle\s+(?:it|that|this|the\s+project)|fix\s+(?:it|that|this)|do\s+that\s+thing\b.*)$|"
    r"^(?:ওটা\s*করো|এটা\s*করো|এটা\s*ঠিক\s*করো)$"
    r")",
    re.IGNORECASE,
)


class IntentGroup(StrEnum):
    GENERAL_QUESTION = "general_question"
    CONVERSATION = "conversation"
    TASK_ACTION = "task_action"
    MEMORY_SAVE = "memory_save"
    MEMORY_LOOKUP = "memory_lookup"
    CONTACT_LOOKUP = "contact_lookup"
    TASK_STATUS = "task_status"
    DEVICE_ACTION = "device_action"
    ENGINEERING_AUDIT = "engineering_audit"
    DEBUG_REQUEST = "debug_request"
    UNSUPPORTED_OR_UNSAFE = "unsupported_or_unsafe"
    UNCERTAIN = "uncertain"


class NormalizedInput(BaseModel):
    raw_text: str
    normalized_text: str
    ascii_digits_text: str
    detected_language: Literal["en", "bn", "mixed_banglish"]
    language_hint: str | None = None


class IntentClassification(BaseModel):
    raw_text: str
    normalized_text: str
    detected_language: Literal["en", "bn", "mixed_banglish"]
    domain: Literal["personal", "engineering_reserved", "unsafe", "unknown"]
    intent_group: IntentGroup
    confidence: float = Field(ge=0.0, le=1.0)
    requires_tool_plan: bool
    needs_clarification: bool
    uncertainty_reason: str | None = None
    clarification_question: str | None = None
    entities: dict[str, Any] = Field(default_factory=dict)


def _detect_language(text: str, language_hint: str | None = None) -> Literal["en", "bn", "mixed_banglish"]:
    has_bn = bool(_BN_CHAR_RE.search(text))
    stripped_urls = _URL_RE.sub(" ", text)
    stripped_paths = _FILE_PATH_RE.sub(" ", stripped_urls)
    latin_words = [w.lower() for w in _LATIN_WORD_RE.findall(stripped_paths)]

    if has_bn and latin_words:
        return "mixed_banglish"
    if has_bn:
        return "bn"
    if latin_words and any(w in _BANGLISH_MARKERS for w in latin_words):
        return "mixed_banglish"
    if not latin_words and language_hint and language_hint.lower().startswith("bn"):
        return "bn"
    return "en"


def normalize_input(text: str, language_hint: str | None = None) -> NormalizedInput:
    raw = text or ""
    nfc = unicodedata.normalize("NFC", raw)
    normalized = re.sub(r"\s+", " ", nfc).strip()
    ascii_digits = normalized.translate(_BN_DIGITS)
    detected = _detect_language(normalized, language_hint=language_hint)
    return NormalizedInput(
        raw_text=raw,
        normalized_text=normalized,
        ascii_digits_text=ascii_digits,
        detected_language=detected,
        language_hint=language_hint,
    )


def _extract_entities(norm: NormalizedInput) -> dict[str, Any]:
    entities: dict[str, Any] = {}

    urls = _URL_RE.findall(norm.normalized_text)
    if urls:
        entities["urls"] = urls

    text_no_urls = _URL_RE.sub(" ", norm.normalized_text)
    file_paths = _FILE_PATH_RE.findall(text_no_urls)
    if file_paths:
        entities["file_paths"] = file_paths

    ascii_no_urls = _URL_RE.sub(" ", norm.ascii_digits_text)
    raw_phones = _PHONE_RE.findall(ascii_no_urls)
    phones: list[str] = []
    for p in raw_phones:
        cleaned = re.sub(r"[\s\-]", "", p)
        digit_count = sum(ch.isdigit() for ch in cleaned)
        if 7 <= digit_count <= 15:
            phones.append(cleaned)
    if phones:
        entities["phone_numbers"] = phones

    return entities


def _clarification_prompt(lang: Literal["en", "bn", "mixed_banglish"]) -> str:
    if lang == "bn":
        return "আপনার অনুরোধটি স্পষ্ট নয়। আপনি ঠিক কী করতে চান তা একটু বিস্তারিত বলবেন?"
    return "Could you clarify what specific action or information you need?"


def classify_intent(text: str, language_hint: str | None = None) -> IntentClassification:
    norm = normalize_input(text, language_hint=language_hint)
    entities = _extract_entities(norm)
    q = norm.normalized_text

    if not q or len(q) < 2:
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="unknown",
            intent_group=IntentGroup.UNCERTAIN,
            confidence=0.15,
            requires_tool_plan=False,
            needs_clarification=True,
            uncertainty_reason="empty_or_too_short",
            clarification_question=_clarification_prompt(norm.detected_language),
            entities=entities,
        )

    # 1. Unsafe / unsupported requests always fail closed first
    if _UNSAFE_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="unsafe",
            intent_group=IntentGroup.UNSUPPORTED_OR_UNSAFE,
            confidence=0.95,
            requires_tool_plan=False,
            needs_clarification=False,
            uncertainty_reason="unsupported_or_unsafe_operation",
            entities=entities,
        )

    # 2. Reserved engineering intents (never infer target repo; full capability in v0.6+)
    if _DEBUG_RESERVED_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="engineering_reserved",
            intent_group=IntentGroup.DEBUG_REQUEST,
            confidence=0.86,
            requires_tool_plan=False,
            needs_clarification=False,
            uncertainty_reason="engineering_domain_reserved_for_v0_6",
            entities=entities,
        )

    if _AUDIT_RESERVED_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="engineering_reserved",
            intent_group=IntentGroup.ENGINEERING_AUDIT,
            confidence=0.88,
            requires_tool_plan=False,
            needs_clarification=False,
            uncertainty_reason="engineering_domain_reserved_for_v0_6",
            entities=entities,
        )

    # 3. Explicitly vague prompts ask for clarification instead of guessing
    if _VAGUE_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="unknown",
            intent_group=IntentGroup.UNCERTAIN,
            confidence=0.35,
            requires_tool_plan=False,
            needs_clarification=True,
            uncertainty_reason="underspecified_request",
            clarification_question=_clarification_prompt(norm.detected_language),
            entities=entities,
        )

    # 4. Casual/hypothetical thoughts should not trigger immediate device or write actions
    if _HYPOTHETICAL_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="personal",
            intent_group=IntentGroup.CONVERSATION,
            confidence=0.78,
            requires_tool_plan=False,
            needs_clarification=False,
            entities=entities,
        )

    # 5. Personal actionable intents
    if _DEVICE_ACTION_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="personal",
            intent_group=IntentGroup.DEVICE_ACTION,
            confidence=0.90,
            requires_tool_plan=True,
            needs_clarification=False,
            entities=entities,
        )

    if _MEMORY_SAVE_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="personal",
            intent_group=IntentGroup.MEMORY_SAVE,
            confidence=0.90,
            requires_tool_plan=True,
            needs_clarification=False,
            entities=entities,
        )

    if _MEMORY_LOOKUP_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="personal",
            intent_group=IntentGroup.MEMORY_LOOKUP,
            confidence=0.88,
            requires_tool_plan=True,
            needs_clarification=False,
            entities=entities,
        )

    if _CONTACT_LOOKUP_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="personal",
            intent_group=IntentGroup.CONTACT_LOOKUP,
            confidence=0.86,
            requires_tool_plan=True,
            needs_clarification=False,
            entities=entities,
        )

    if _TASK_STATUS_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="personal",
            intent_group=IntentGroup.TASK_STATUS,
            confidence=0.85,
            requires_tool_plan=False,
            needs_clarification=False,
            entities=entities,
        )

    if _TASK_ACTION_RE.search(q) or (entities.get("file_paths") and _FILE_VERB_RE.search(q)):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="personal",
            intent_group=IntentGroup.TASK_ACTION,
            confidence=0.86,
            requires_tool_plan=True,
            needs_clarification=False,
            entities=entities,
        )

    # 6. Direct-reply personal intents (no task creation)
    if _CONVERSATION_RE.search(q):
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="personal",
            intent_group=IntentGroup.CONVERSATION,
            confidence=0.92,
            requires_tool_plan=False,
            needs_clarification=False,
            entities=entities,
        )

    word_count = len(q.split())
    if (_GENERAL_QUESTION_RE.search(q) or q.endswith("?")) and word_count >= 3:
        return IntentClassification(
            raw_text=norm.raw_text,
            normalized_text=q,
            detected_language=norm.detected_language,
            domain="personal",
            intent_group=IntentGroup.GENERAL_QUESTION,
            confidence=0.82,
            requires_tool_plan=False,
            needs_clarification=False,
            entities=entities,
        )

    # 7. Safe low-confidence fallback
    return IntentClassification(
        raw_text=norm.raw_text,
        normalized_text=q,
        detected_language=norm.detected_language,
        domain="unknown",
        intent_group=IntentGroup.UNCERTAIN,
        confidence=0.40,
        requires_tool_plan=False,
        needs_clarification=True,
        uncertainty_reason="low_confidence_unmatched_intent",
        clarification_question=_clarification_prompt(norm.detected_language),
        entities=entities,
    )
