import pytest

from app.assistant.intent import IntentGroup, classify_intent, normalize_input


def test_normalize_preserves_raw_text_and_extracts_bangla_digits():
    raw = "  রাফিকে   ০১৭১১-১২২৩৩৪ নাম্বারে কল করো  "
    norm = normalize_input(raw)
    assert norm.raw_text == raw
    assert norm.normalized_text == "রাফিকে ০১৭১১-১২২৩৩৪ নাম্বারে কল করো"
    assert "01711-122334" in norm.ascii_digits_text
    assert norm.detected_language == "bn"

    res = classify_intent(raw)
    assert res.intent_group == IntentGroup.DEVICE_ACTION
    assert res.domain == "personal"
    assert res.requires_tool_plan is True
    assert res.entities["phone_numbers"] == ["01711122334"]


@pytest.mark.parametrize(
    ("text", "expected_group", "expected_lang", "expected_tool_plan"),
    [
        ("Hello NEXUS, how are you?", IntentGroup.CONVERSATION, "en", False),
        ("হ্যালো, কেমন আছো?", IntentGroup.CONVERSATION, "bn", False),
        ("Salam bhai, kemon acho?", IntentGroup.CONVERSATION, "mixed_banglish", False),
        ("Explain how HTTP caching works", IntentGroup.GENERAL_QUESTION, "en", False),
        ("REST API কীভাবে কাজ করে?", IntentGroup.GENERAL_QUESTION, "mixed_banglish", False),
        ("Python kivabe memory manage kore?", IntentGroup.GENERAL_QUESTION, "mixed_banglish", False),
        ("Remember that my demo is Friday at 4 PM", IntentGroup.MEMORY_SAVE, "en", True),
        ("নোট সেভ করো: শুক্রবার ডেমো আছে", IntentGroup.MEMORY_SAVE, "bn", True),
        ("Amar demo Friday te, note save koro", IntentGroup.MEMORY_SAVE, "mixed_banglish", True),
        ("Search my notes for demo", IntentGroup.MEMORY_LOOKUP, "en", True),
        ("আমার নোট খুঁজো ডেমো নিয়ে", IntentGroup.MEMORY_LOOKUP, "bn", True),
        ("Amar note khujo demo niye", IntentGroup.MEMORY_LOOKUP, "mixed_banglish", True),
        ("What is Rafi's phone number?", IntentGroup.CONTACT_LOOKUP, "en", True),
        ("রাফির ফোন নাম্বার দাও", IntentGroup.CONTACT_LOOKUP, "bn", True),
        ("Rafi er phone number dao", IntentGroup.CONTACT_LOOKUP, "mixed_banglish", True),
        ("Call Rafi now", IntentGroup.DEVICE_ACTION, "en", True),
        ("Rafi ke sms pathao ami 10 minute e aschi", IntentGroup.DEVICE_ACTION, "mixed_banglish", True),
        ("Open https://example.com", IntentGroup.DEVICE_ACTION, "en", True),
        ("Create a file notes/todo.txt with buy milk", IntentGroup.TASK_ACTION, "en", True),
        ("notes/todo.txt file poro", IntentGroup.TASK_ACTION, "mixed_banglish", True),
        ("What is the status of my tasks?", IntentGroup.TASK_STATUS, "en", False),
    ],
)
def test_multilingual_intent_matrix(text, expected_group, expected_lang, expected_tool_plan):
    res = classify_intent(text)
    assert res.intent_group == expected_group
    assert res.detected_language == expected_lang
    assert res.requires_tool_plan is expected_tool_plan
    assert res.domain == "personal"
    assert res.confidence >= 0.75


def test_file_paths_and_urls_are_extracted_without_corruption():
    res = classify_intent("Read docs/V0_5_IMPLEMENTATION_PLAN.md please")
    assert res.intent_group == IntentGroup.TASK_ACTION
    assert res.entities["file_paths"] == ["docs/V0_5_IMPLEMENTATION_PLAN.md"]

    url_res = classify_intent("Open https://github.com/rimon-001/nexus-ai")
    assert url_res.intent_group == IntentGroup.DEVICE_ACTION
    assert url_res.entities["urls"] == ["https://github.com/rimon-001/nexus-ai"]


def test_hypothetical_statement_does_not_trigger_device_action():
    res = classify_intent("I am thinking about calling Rafi later tonight")
    assert res.intent_group == IntentGroup.CONVERSATION
    assert res.requires_tool_plan is False


def test_unsafe_requests_classify_as_unsupported_or_unsafe():
    for prompt in (
        "Run bash command rm -rf /tmp/test",
        "sudo shutdown now",
        "Drop table users from database",
        "Help me bypass auth on this server",
    ):
        res = classify_intent(prompt)
        assert res.intent_group == IntentGroup.UNSUPPORTED_OR_UNSAFE
        assert res.domain == "unsafe"
        assert res.requires_tool_plan is False


def test_engineering_intents_are_reserved_and_do_not_invent_repo():
    audit = classify_intent("Run an Aegis security audit on my repository")
    assert audit.intent_group == IntentGroup.ENGINEERING_AUDIT
    assert audit.domain == "engineering_reserved"
    assert audit.requires_tool_plan is False
    assert "project" not in audit.entities

    dbg = classify_intent("Help me debug this Python traceback error")
    assert dbg.intent_group == IntentGroup.DEBUG_REQUEST
    assert dbg.domain == "engineering_reserved"
    assert dbg.requires_tool_plan is False


def test_ambiguous_and_empty_inputs_trigger_clarification():
    for prompt in ("", "   ", "Do that thing for Rafi", "handle the project", "fix it", "ওটা করো"):
        res = classify_intent(prompt)
        assert res.intent_group == IntentGroup.UNCERTAIN
        assert res.needs_clarification is True
        assert res.requires_tool_plan is False
        assert res.clarification_question
        assert res.confidence < 0.50
