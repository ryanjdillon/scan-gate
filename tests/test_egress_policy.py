"""The gateway-neutral egress policy: verdicts for request bodies.

The policy is a value passed to ``inspect``, so each test states the rules it
relies on. The secret-scan sidecar client is a spec'd mock (its real IO is
tested in ``test_secretscan.py``). All secrets are fake vectors.
"""

from __future__ import annotations

import base64
import codecs
import json
import logging
import random
import textwrap
import unicodedata
from unittest.mock import create_autospec

import pytest
from corpus_detect import Span

from scan_gate.config import Settings
from scan_gate.egress.policy import (
    ATTACHMENT,
    MAX_REDACT_VALUES,
    RESIDUAL,
    SCAN_ONLY,
    SEPARATOR,
    SHORT,
    TOO_MANY,
    UNLOCATED,
    EgressPolicy,
    dumps,
    inspect,
    redact_payload,
    scan_texts,
    warn_if_secrets_unblocked,
)
from scan_gate.egress.secretscan import (
    SecretScanError,
    SecretScanMalformed,
    SecretScanner,
    SecretScanStatus,
    SecretScanTimeout,
    SecretScanTooLarge,
    SecretScanUnavailable,
    SecretSpan,
)

FAKE_PRIVATE_KEY = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n"
    "-----END OPENSSH PRIVATE KEY-----"
)


# A fake GitHub PAT: the right shape, never issued.
FAKE_GHP = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
GHP_TYPE = "secret:betterleaks:github-pat"
# A token only the (mocked) sidecar knows; corpus-detect finds nothing in it.
SIDECAR_ONLY = "zq" + "Xy7Wv3Ut9Sr1" * 3
SIDECAR_TYPE = "secret:betterleaks:generic-api-key"


@pytest.fixture
def scanner():
    """The sidecar client, finding nothing unless a test says otherwise."""
    mock = create_autospec(SecretScanner, instance=True)
    mock.spans.return_value = []
    return mock


def finds(scanner, needle: str, entity_type: str = GHP_TYPE) -> None:
    """Make ``scanner`` report every occurrence of ``needle`` in the text it is sent."""

    def spans(text: str) -> list[Span]:
        found, at = [], text.find(needle)
        while at >= 0:
            found.append(Span(at, at + len(needle), entity_type, "secret"))
            at = text.find(needle, at + 1)
        return found

    scanner.spans.side_effect = spans


@pytest.fixture
def policy():
    return EgressPolicy(
        skip_models=frozenset({"qwen3-coder"}),
        batch_clients=frozenset({"corpus-enrich"}),
        batch_max_bytes=200,
    )


def chat(content: str, model: str = "DeepSeek-V4-Flash") -> bytes:
    return json.dumps({"model": model, "messages": [{"role": "user", "content": content}]}).encode()


# --------------------------------------------------------------------------- #
# payload walking
# --------------------------------------------------------------------------- #
def test_redact_payload_openai_string_content(scanner):
    data = {"messages": [{"role": "user", "content": "key AKIAIOSFODNN7EXAMPLE"}]}
    counts = redact_payload(data, scanner)
    assert "AKIAIOSFODNN7EXAMPLE" not in data["messages"][0]["content"]
    assert counts == {"aws_access_key": 1}


def test_redact_payload_content_parts_and_anthropic_system(scanner):
    data = {
        "system": "contact alice@example.org",
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "card 4111 1111 1111 1111 now"}]}
        ],
    }
    counts = redact_payload(data, scanner)
    assert "alice@example.org" not in data["system"]
    assert "4111" not in data["messages"][0]["content"][0]["text"]
    assert counts == {"email": 1, "credit_card": 1}


def test_redact_payload_anthropic_system_parts(scanner):
    data = {"system": [{"type": "text", "text": "mail bob@example.net"}], "messages": []}
    redact_payload(data, scanner)
    assert "bob@example.net" not in data["system"][0]["text"]


def test_redact_payload_ignores_non_dict_messages(scanner):
    data = {"messages": ["not a dict", {"role": "user", "content": "key AKIAIOSFODNN7EXAMPLE"}]}
    assert redact_payload(data, scanner) == {"aws_access_key": 1}


# --------------------------------------------------------------------------- #
# verdicts
# --------------------------------------------------------------------------- #
def test_clean_body_passes(policy, scanner):
    assert inspect(chat("lunch at noon?"), policy=policy, scanner=scanner).action == "pass"


def test_dirty_body_is_replaced_with_a_redacted_one(policy, scanner):
    verdict = inspect(chat("key AKIAIOSFODNN7EXAMPLE"), policy=policy, scanner=scanner)
    assert verdict.action == "replace"
    assert "AKIAIOSFODNN7EXAMPLE" not in json.loads(verdict.body)["messages"][0]["content"]


def test_private_key_is_refused_403_without_echoing_it(policy, scanner):
    verdict = inspect(chat(FAKE_PRIVATE_KEY), policy=policy, scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)
    assert "private_key" in verdict.detail
    assert b"PRIVATE KEY" not in verdict.body and "PRIVATE KEY" not in verdict.detail


def test_without_block_types_a_private_key_is_redacted_instead(scanner):
    verdict = inspect(
        chat(FAKE_PRIVATE_KEY), policy=EgressPolicy(block_types=frozenset()), scanner=scanner
    )
    assert verdict.action == "replace"
    assert b"PRIVATE KEY" not in verdict.body


@pytest.mark.parametrize("body", [b"not json at all", b"[1, 2, 3]"])
def test_uninspectable_body_is_refused_by_default(body, scanner):
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status, verdict.detail) == ("refuse", 403, "unredactable")


@pytest.mark.parametrize("body", [b"--boundary\r\n...", b"\xff\xfe\x00audio", b"[1, 2, 3]"])
def test_uninspectable_body_passes_when_pass_unparseable(body, scanner):
    # Multipart audio uploads take this path.
    assert (
        inspect(body, policy=EgressPolicy(pass_unparseable=True), scanner=scanner).action == "pass"
    )


@pytest.mark.parametrize("pass_unparseable", [False, True])
def test_incomplete_uninspectable_body_is_refused_unbuffered(pass_unparseable, scanner):
    policy = EgressPolicy(pass_unparseable=pass_unparseable)
    verdict = inspect(b'{"model": "m", "mess', policy=policy, complete=False, scanner=scanner)
    assert (verdict.action, verdict.status, verdict.detail) == ("refuse", 403, "unbuffered")


def test_incomplete_json_body_is_scanned_as_usual(scanner):
    verdict = inspect(
        chat("mail jane@example.com"), policy=EgressPolicy(), complete=False, scanner=scanner
    )
    assert verdict.action == "replace" and b"jane@example.com" not in verdict.body


def test_pass_unparseable_does_not_skip_scanning_json(scanner):
    verdict = inspect(
        chat(FAKE_PRIVATE_KEY), policy=EgressPolicy(pass_unparseable=True), scanner=scanner
    )
    assert (verdict.action, verdict.status) == ("refuse", 403)


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({}, False),
        ({"CORPUS_SCAN_GATE_PASS_UNPARSEABLE": "true"}, True),
        ({"CORPUS_SCAN_GATE_FAIL_OPEN": "true"}, True),
        ({"CORPUS_SCAN_GATE_FAIL_OPEN": "false"}, False),
    ],
)
def test_policy_reads_pass_unparseable_or_its_alias(monkeypatch, env, expected):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert EgressPolicy.from_settings(Settings()).pass_unparseable is expected


def test_empty_body_passes(policy, scanner):
    assert inspect(b"", policy=policy, scanner=scanner).action == "pass"


def test_image_parts_pass_through_byte_identical(policy, scanner):
    # Only text is redacted: an inline image must come back unchanged, or the
    # provider receives a corrupt image.
    image = "data:image/jpeg;base64," + "QUtJQUlPU0ZPRE5ON0VYQU1QTEU+/9j/4AAQ" * 2000
    body = json.dumps(
        {
            "model": "DeepSeek-V4-Flash",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "who is alice@example.org?"},
                        {"type": "image_url", "image_url": {"url": image}},
                    ],
                }
            ],
        }
    ).encode()
    parts = json.loads(inspect(body, policy=policy, scanner=scanner).body)["messages"][0]["content"]
    assert "alice@example.org" not in parts[0]["text"]
    assert parts[1] == {"type": "image_url", "image_url": {"url": image}}


# --------------------------------------------------------------------------- #
# local models and batch clients
# --------------------------------------------------------------------------- #
def test_skipped_local_model_passes_unscanned(policy, scanner):
    # Served locally, so even a private key never leaves the network.
    assert (
        inspect(chat(FAKE_PRIVATE_KEY, model="qwen3-coder"), policy=policy, scanner=scanner).action
        == "pass"
    )


def test_model_not_in_the_skip_list_is_scanned(policy, scanner):
    verdict = inspect(
        chat(FAKE_PRIVATE_KEY, model="DeepSeek-V4-Flash"), policy=policy, scanner=scanner
    )
    assert verdict.action == "refuse"


def test_skip_list_matches_exact_names_only(policy, scanner):
    # A near-miss name is scanned: a typo can only make the gate scan more.
    verdict = inspect(
        chat(FAKE_PRIVATE_KEY, model="qwen3-coder-cloud"), policy=policy, scanner=scanner
    )
    assert verdict.action == "refuse"


def test_batch_client_over_the_limit_on_a_scanned_model_gets_413(policy, scanner):
    verdict = inspect(chat("x" * 500), "corpus-enrich", policy=policy, scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 413)
    assert json.loads(verdict.body)["error"]["type"] == "request_too_large"


def test_batch_client_over_the_limit_on_a_local_model_passes(policy, scanner):
    assert (
        inspect(
            chat("x" * 500, model="qwen3-coder"), "corpus-enrich", policy=policy, scanner=scanner
        ).action
        == "pass"
    )


def test_other_client_over_the_limit_passes(policy, scanner):
    assert inspect(chat("x" * 500), "orchestrator", policy=policy, scanner=scanner).action == "pass"


def test_batch_client_under_the_limit_is_scanned_normally(policy, scanner):
    assert inspect(chat("hi"), "corpus-enrich", policy=policy, scanner=scanner).action == "pass"


def test_policy_reads_comma_separated_settings(monkeypatch):
    # Settings come from the environment; a fresh Settings() reads it.
    from scan_gate.config import Settings

    monkeypatch.setenv("CORPUS_SCAN_GATE_SKIP_MODELS", " qwen3-coder , local-embed ,")
    monkeypatch.setenv("CORPUS_SCAN_GATE_BATCH_CLIENTS", "corpus-enrich")
    loaded = EgressPolicy.from_settings(Settings())
    assert loaded.skip_models == frozenset({"qwen3-coder", "local-embed"})
    assert loaded.batch_clients == frozenset({"corpus-enrich"})


def test_non_string_model_is_scanned(policy, scanner):
    body = {"model": ["qwen3-coder"], "messages": [{"role": "user", "content": FAKE_PRIVATE_KEY}]}
    assert inspect(json.dumps(body).encode(), policy=policy, scanner=scanner).action == "refuse"


def test_body_without_a_model_is_scanned(policy, scanner):
    body = {"messages": [{"role": "user", "content": FAKE_PRIVATE_KEY}]}
    assert inspect(json.dumps(body).encode(), policy=policy, scanner=scanner).action == "refuse"


@pytest.mark.parametrize(
    "body",
    [
        {"model": "text-embedding-3", "input": FAKE_PRIVATE_KEY},
        {"model": "text-embedding-3", "input": ["fine", FAKE_PRIVATE_KEY]},
        {"model": "gpt-3.5-turbo-instruct", "prompt": FAKE_PRIVATE_KEY},
        {
            "model": "DeepSeek-V4-Flash",
            "messages": [
                {
                    "role": "assistant",
                    "tool_calls": [{"function": {"name": "f", "arguments": FAKE_PRIVATE_KEY}}],
                }
            ],
        },
        {
            "model": "claude-x",
            "messages": [
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "name": "f",
                            "input": {"q": [FAKE_PRIVATE_KEY], "n": 3},
                        },
                    ],
                }
            ],
        },
        {
            "model": "claude-x",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "content": [{"type": "text", "text": FAKE_PRIVATE_KEY}],
                        }
                    ],
                }
            ],
        },
    ],
    ids=[
        "embeddings",
        "embeddings-list",
        "completions",
        "tool-call-args",
        "nested-tool-result",
        "anthropic-tool-use-input",
    ],
)
def test_every_text_container_is_scanned(policy, body, scanner):
    assert inspect(json.dumps(body).encode(), policy=policy, scanner=scanner).action == "refuse"


def test_token_id_input_carries_no_text(policy, scanner):
    body = {"model": "text-embedding-3", "input": [[1, 2, 3]]}
    assert inspect(json.dumps(body).encode(), policy=policy, scanner=scanner).action == "pass"


def test_invalid_utf8_body_is_uninspectable(policy, scanner):
    assert inspect(b"\xff\xfe not utf8", policy=policy, scanner=scanner).action == "refuse"


def test_non_list_tool_calls_are_ignored(policy, scanner):
    body = {"model": "DeepSeek-V4-Flash", "messages": [{"role": "assistant", "tool_calls": "x"}]}
    assert inspect(json.dumps(body).encode(), policy=policy, scanner=scanner).action == "pass"


def test_tts_input_is_redacted(policy, scanner):
    # TTS text is the one non-chat JSON shape that goes to a cloud model.
    body = {"model": "kokoro", "input": "call jane@example.com tomorrow", "voice": "af_heart"}
    verdict = inspect(json.dumps(body).encode(), policy=policy, scanner=scanner)
    assert verdict.action == "replace"
    redacted = json.loads(verdict.body)
    assert "jane@example.com" not in redacted["input"]
    assert redacted["voice"] == "af_heart"


def test_anthropic_messages_body_is_redacted(policy, scanner):
    body = {
        "model": "claude-x",
        "system": [{"type": "text", "text": "owner: jane@example.com"}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "mail bob@example.net"}]}
        ],
    }
    redacted = json.loads(inspect(json.dumps(body).encode(), policy=policy, scanner=scanner).body)
    assert "jane@example.com" not in redacted["system"][0]["text"]
    assert "bob@example.net" not in redacted["messages"][0]["content"][0]["text"]


# --------------------------------------------------------------------------- #
# the secret-scan sidecar
# --------------------------------------------------------------------------- #
def test_sidecar_and_corpus_detect_spans_are_both_redacted(policy, scanner):
    finds(scanner, SIDECAR_ONLY, SIDECAR_TYPE)
    body = chat(f"mail jane@example.com with {SIDECAR_ONLY} please")
    verdict = inspect(body, policy=EgressPolicy(block_types=frozenset()), scanner=scanner)
    assert verdict.action == "replace"
    content = json.loads(verdict.body)["messages"][0]["content"]
    assert content == f"mail [REDACTED:email] with [REDACTED:{SIDECAR_TYPE}] please"
    assert json.loads(verdict.detail) == {"email": 1, SIDECAR_TYPE: 1}


def test_a_token_both_detectors_find_counts_under_both_types(scanner):
    # corpus-detect masks it as github_token (the identical span's smaller type
    # name), but the sidecar's finding is still counted, so a block on it holds.
    finds(scanner, FAKE_GHP)
    verdict = inspect(
        chat(f"use {FAKE_GHP}"), policy=EgressPolicy(block_types=frozenset()), scanner=scanner
    )
    assert json.loads(verdict.body)["messages"][0]["content"] == "use [REDACTED:github_token]"
    assert json.loads(verdict.detail) == {"github_token": 1, GHP_TYPE: 1}


def test_a_secret_overlapping_pii_wins(scanner):
    # The sidecar's span covers the whole line, the email inside it included.
    text = "token=jane@example.com:" + SIDECAR_ONLY
    finds(scanner, text, SIDECAR_TYPE)
    verdict = inspect(chat(text), policy=EgressPolicy(block_types=frozenset()), scanner=scanner)
    assert json.loads(verdict.body)["messages"][0]["content"] == f"[REDACTED:{SIDECAR_TYPE}]"
    assert json.loads(verdict.detail) == {SIDECAR_TYPE: 1}


@pytest.mark.parametrize(
    ("token", "rule"),
    [
        (FAKE_GHP, GHP_TYPE),
        (SIDECAR_ONLY, SIDECAR_TYPE),
        (SIDECAR_ONLY, "secret:betterleaks:auth0-client-secret_1"),
    ],
)
def test_a_betterleaks_finding_is_refused_with_the_default_block_types(scanner, token, rule):
    finds(scanner, token, rule)
    verdict = inspect(chat(f"use {token}"), policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)
    assert json.loads(verdict.body)["error"]["type"] == "egress_policy"
    assert rule in verdict.detail
    assert token not in verdict.detail and token.encode() not in verdict.body


def test_default_block_types_come_from_settings():
    loaded = EgressPolicy.from_settings(Settings())
    assert loaded.block_types == frozenset({"private_key", "secret:betterleaks:*"})


@pytest.mark.parametrize(
    ("entity_type", "blocked"),
    [
        ("private_key", True),
        ("secret:betterleaks:github-pat", True),
        ("secret:betterleaks:", True),
        ("secret:betterleak", False),
        ("private_key_x", False),
        ("aws_access_key", False),
        ("email", False),
    ],
)
def test_block_types_match_exact_names_and_star_prefixes(entity_type, blocked):
    assert EgressPolicy().blocks(entity_type) is blocked


def test_a_trailing_star_prefix_from_settings_still_matches(monkeypatch):
    monkeypatch.setenv("CORPUS_SCAN_GATE_BLOCK_TYPES", "secret:*")
    loaded = EgressPolicy.from_settings(Settings())
    assert loaded.blocks("secret:betterleaks:github-pat")
    assert not loaded.blocks("private_key")


@pytest.mark.parametrize(
    ("block_types", "covered"),
    [
        (frozenset({"secret:betterleaks:*"}), True),
        (frozenset({"secret:*"}), True),
        (frozenset({"private_key", "secret:betterleaks:github-pat"}), False),
        (frozenset({"secret:betterleaks:github*"}), False),
        (frozenset(), False),
    ],
)
def test_blocks_every_needs_a_star_prefix_covering_the_whole_prefix(block_types, covered):
    policy = EgressPolicy(block_types=block_types)
    assert policy.blocks_every("secret:betterleaks:") is covered


def _warnings(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]


@pytest.mark.parametrize("block_types", ["private_key", "secret:betterleaks:github-pat", ""])
def test_unblocked_betterleaks_findings_are_warned_at_startup(monkeypatch, caplog, block_types):
    monkeypatch.setenv("CORPUS_SCAN_GATE_BLOCK_TYPES", block_types)
    warn_if_secrets_unblocked(Settings())
    (message,) = _warnings(caplog)
    assert "secret:betterleaks:*" in message
    assert "Betterleaks findings will be redacted, not blocked" in message


@pytest.mark.parametrize("block_types", ["private_key,secret:betterleaks:*", "secret:*"])
def test_covered_betterleaks_findings_are_not_warned(monkeypatch, caplog, block_types):
    monkeypatch.setenv("CORPUS_SCAN_GATE_BLOCK_TYPES", block_types)
    warn_if_secrets_unblocked(Settings())
    assert _warnings(caplog) == []


def test_no_unblocked_warning_while_the_sidecar_is_disabled(monkeypatch, caplog):
    monkeypatch.setenv("CORPUS_SCAN_GATE_BLOCK_TYPES", "private_key")
    monkeypatch.setenv("CORPUS_SCAN_GATE_SECRETSCAN_ENABLED", "false")
    warn_if_secrets_unblocked(Settings())
    assert _warnings(caplog) == []


def test_block_types_override_from_env(monkeypatch, scanner):
    monkeypatch.setenv("CORPUS_SCAN_GATE_BLOCK_TYPES", "private_key")
    loaded = EgressPolicy.from_settings(Settings())
    finds(scanner, SIDECAR_ONLY, SIDECAR_TYPE)
    verdict = inspect(chat(f"use {SIDECAR_ONLY}"), policy=loaded, scanner=scanner)
    assert verdict.action == "replace"
    assert SIDECAR_ONLY.encode() not in verdict.body


GENERIC_PASSWORD_TYPE = "secret:betterleaks:generic-password"
# A fake config line of the kind a web page shows as an example.
FAKE_PASSWORD_VALUE = "Hunter2-" + "Qx9Lm4Vb"
FAKE_PASSWORD_LINE = f'admin_password = "{FAKE_PASSWORD_VALUE}"'


def _redact_only_policy() -> EgressPolicy:
    return EgressPolicy(redact_only_types=frozenset({GENERIC_PASSWORD_TYPE}))


def reports_context_once(
    scanner,
    *,
    secret: bool = True,
    extra: tuple[str, str] | None = None,
    value: str = FAKE_PASSWORD_VALUE,
) -> str:
    """Make ``scanner`` act as the real sidecar does for generic-password: one
    finding over the first ``admin_password = "<value>"`` line only, with the
    captured value's offsets inside it (or none, ``secret=False``), never other
    bare copies. ``extra`` adds one plain finding of ``(needle, type)``.
    Returns the line."""
    line = f'admin_password = "{value}"'

    def spans(text: str) -> list[Span]:
        found: list[Span] = []
        at = text.find(line)
        if at >= 0:
            start = at + line.index(value)
            offsets = (start, start + len(value)) if secret else (-1, -1)
            found.append(SecretSpan(at, at + len(line), GENERIC_PASSWORD_TYPE, "secret", *offsets))
        if extra and (x := text.find(extra[0])) >= 0:
            found.append(SecretSpan(x, x + len(extra[0]), extra[1], "secret", x, x + len(extra[0])))
        return found

    scanner.spans.side_effect = spans
    return line


def two_messages(first: str, second: str) -> bytes:
    return json.dumps(
        {
            "model": "DeepSeek-V4-Flash",
            "messages": [
                {"role": "user", "content": first},
                {"role": "assistant", "content": second},
            ],
        }
    ).encode()


def test_a_redact_only_value_is_masked_everywhere_and_the_request_passes(scanner):
    reports_context_once(scanner)
    body = two_messages(
        f"the docs show {FAKE_PASSWORD_LINE}",
        f"so log in with {FAKE_PASSWORD_VALUE}, then type {FAKE_PASSWORD_VALUE} again",
    )
    verdict = inspect(body, policy=_redact_only_policy(), scanner=scanner)
    assert verdict.action == "replace"
    # The sidecar reported only the first line; every other bare copy of the
    # value, in another message too, is still absent from the forwarded body.
    assert FAKE_PASSWORD_VALUE.encode() not in verdict.body
    first, second = (m["content"] for m in json.loads(verdict.body)["messages"])
    assert first == f"the docs show [REDACTED:{GENERIC_PASSWORD_TYPE}]"
    marker = f"[REDACTED:{GENERIC_PASSWORD_TYPE}]"
    assert second == f"so log in with {marker}, then type {marker} again"
    assert FAKE_PASSWORD_VALUE not in verdict.detail


def test_a_redact_only_finding_without_its_value_is_refused(scanner):
    reports_context_once(scanner, secret=False)
    body = two_messages(FAKE_PASSWORD_LINE, f"again {FAKE_PASSWORD_VALUE}")
    verdict = inspect(body, policy=_redact_only_policy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)
    assert UNLOCATED in verdict.detail
    assert FAKE_PASSWORD_VALUE.encode() not in verdict.body


def test_a_plain_span_from_an_older_client_is_refused_as_unlocated(scanner):
    finds(scanner, FAKE_PASSWORD_LINE, GENERIC_PASSWORD_TYPE)
    verdict = inspect(chat(FAKE_PASSWORD_LINE), policy=_redact_only_policy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


def test_without_redact_only_types_generic_password_is_refused(scanner):
    reports_context_once(scanner)
    verdict = inspect(chat(FAKE_PASSWORD_LINE), policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


def test_redact_only_types_exempt_no_other_betterleaks_rule(scanner):
    finds(scanner, SIDECAR_ONLY, SIDECAR_TYPE)
    verdict = inspect(chat(f"use {SIDECAR_ONLY}"), policy=_redact_only_policy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


def test_a_private_key_is_still_refused_with_redact_only_types(scanner):
    verdict = inspect(chat(FAKE_PRIVATE_KEY), policy=_redact_only_policy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


def test_a_redact_only_finding_beside_a_blocked_one_is_refused(scanner):
    reports_context_once(scanner, extra=(SIDECAR_ONLY, SIDECAR_TYPE))
    body = chat(f"{FAKE_PASSWORD_LINE} and {SIDECAR_ONLY}")
    verdict = inspect(body, policy=_redact_only_policy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


def test_the_same_token_under_a_redact_only_and_a_blocked_rule_is_refused(scanner):
    reports_context_once(scanner, extra=(FAKE_PASSWORD_LINE, SIDECAR_TYPE))
    verdict = inspect(chat(FAKE_PASSWORD_LINE), policy=_redact_only_policy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


def test_redact_only_types_come_from_settings(monkeypatch):
    monkeypatch.setenv("CORPUS_SCAN_GATE_REDACT_ONLY_TYPES", GENERIC_PASSWORD_TYPE)
    loaded = EgressPolicy.from_settings(Settings())
    assert loaded.redact_only_types == frozenset({GENERIC_PASSWORD_TYPE})
    assert not loaded.blocks(GENERIC_PASSWORD_TYPE)
    assert loaded.blocks(SIDECAR_TYPE) and loaded.blocks("private_key")
    # The startup warning is about the block list only; it still sees it covered.
    assert loaded.blocks_every("secret:betterleaks:")


@pytest.mark.parametrize(
    "error",
    [
        SecretScanUnavailable("x"),
        SecretScanTimeout("x"),
        SecretScanStatus(413),
        SecretScanStatus(500),
        SecretScanStatus(504),
        SecretScanMalformed("x"),
    ],
    ids=lambda e: type(e).__name__ + str(getattr(e, "status", "")),
)
def test_a_sidecar_failure_propagates_for_the_adapter_to_refuse(policy, scanner, error):
    scanner.spans.side_effect = error
    with pytest.raises(SecretScanError):
        inspect(chat("lunch at noon?"), policy=EgressPolicy(pass_unparseable=True), scanner=scanner)


def test_text_too_large_to_scan_is_refused_413(scanner):
    scanner.spans.side_effect = SecretScanTooLarge("too_large_to_scan")
    verdict = inspect(chat("x" * 100), policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status, verdict.detail) == ("refuse", 413, "too_large_to_scan")
    assert json.loads(verdict.body)["error"]["type"] == "request_too_large"


def test_skipped_local_model_is_not_sent_to_the_sidecar(policy, scanner):
    inspect(chat("anything", model="qwen3-coder"), policy=policy, scanner=scanner)
    scanner.spans.assert_not_called()


@pytest.mark.parametrize("pass_unparseable", [False, True])
def test_unparseable_body_is_not_sent_to_the_sidecar(scanner, pass_unparseable):
    policy = EgressPolicy(pass_unparseable=pass_unparseable)
    inspect(b"--boundary\r\nRIFF", policy=policy, scanner=scanner)
    inspect(b"[1, 2]", policy=policy, scanner=scanner)
    scanner.spans.assert_not_called()


def test_batch_client_over_the_limit_is_not_sent_to_the_sidecar(policy, scanner):
    inspect(chat("x" * 500), "corpus-enrich", policy=policy, scanner=scanner)
    scanner.spans.assert_not_called()


def test_body_without_any_string_is_not_sent_to_the_sidecar(policy, scanner):
    # Every key is text too, so only an empty object has nothing to scan.
    inspect(b"{}", policy=policy, scanner=scanner)
    scanner.spans.assert_not_called()


def test_without_a_scanner_corpus_detect_still_redacts(policy):
    verdict = inspect(chat("key AKIAIOSFODNN7EXAMPLE"), policy=policy, scanner=None)
    assert verdict.action == "replace"
    assert b"AKIAIOSFODNN7EXAMPLE" not in verdict.body


def test_every_text_field_goes_out_in_one_sidecar_call(policy, scanner):
    body = {
        "model": "claude-x",
        "system": "be brief",
        "messages": [
            {"role": "user", "content": "first"},
            {"role": "user", "content": [{"type": "text", "text": "second"}]},
            {"role": "assistant", "tool_calls": [{"function": {"arguments": "third"}}]},
            {"role": "assistant", "content": [{"type": "tool_use", "input": {"q": ["fourth"]}}]},
        ],
    }
    inspect(json.dumps(body).encode(), policy=policy, scanner=scanner)
    scanner.spans.assert_called_once()
    sent = scanner.spans.call_args.args[0]
    # The free text comes first, then each distinct scan-only string once.
    assert sent.startswith(SEPARATOR.join(["be brief", "first", "second", "third", "fourth"]))
    scan_only = sent.split(SEPARATOR)[5:]
    assert {"claude-x", "role", "assistant", "tool_use", "q"} <= set(scan_only)
    assert len(scan_only) == len(set(scan_only))


def test_sidecar_logging_carries_types_and_counts_only(policy, scanner, caplog):
    finds(scanner, FAKE_GHP)
    with caplog.at_level(logging.DEBUG):
        inspect(chat(f"tell me about {FAKE_GHP}"), policy=policy, scanner=scanner)
    assert GHP_TYPE in caplog.text
    assert FAKE_GHP not in caplog.text and "tell me" not in caplog.text


# --------------------------------------------------------------------------- #
# batching: one joined text, spans mapped back per field
# --------------------------------------------------------------------------- #
def returning(scanner, *spans: Span):
    scanner.spans.side_effect = None
    scanner.spans.return_value = list(spans)
    return scanner


def test_batched_offsets_map_back_to_each_field_with_non_ascii_text(scanner):
    texts = ["Hei på deg 😀 ", "ærlig talt: " + FAKE_GHP + " ✓", "", "ingen"]
    finds(scanner, FAKE_GHP)
    per_text = scan_texts(scanner, texts)
    start = texts[1].index(FAKE_GHP)
    assert per_text == [[], [Span(start, start + len(FAKE_GHP), GHP_TYPE, "secret")], [], []]
    assert texts[1][per_text[1][0].start : per_text[1][0].end] == FAKE_GHP


def test_span_crossing_a_field_boundary_is_clipped_to_each_field(scanner):
    texts = ["abc😀de", "fgh", "ijk"]
    # Joined: "abc😀de\n\nfgh\n\nijk"; this span runs from "d" into "g".
    joined = SEPARATOR.join(texts)
    returning(scanner, Span(joined.index("d"), joined.index("g") + 1, GHP_TYPE, "secret"))
    assert scan_texts(scanner, texts) == [
        [Span(4, 6, GHP_TYPE, "secret")],
        [Span(0, 2, GHP_TYPE, "secret")],
        [],
    ]


def test_span_ending_exactly_at_a_field_boundary_stays_in_its_field(scanner):
    texts = ["key " + FAKE_GHP, FAKE_GHP]
    finds(scanner, FAKE_GHP)
    first = Span(4, 4 + len(FAKE_GHP), GHP_TYPE, "secret")
    assert scan_texts(scanner, texts) == [[first], [Span(0, len(FAKE_GHP), GHP_TYPE, "secret")]]


def test_span_only_on_the_separator_is_dropped(scanner):
    texts = ["ab", "cd"]
    returning(scanner, Span(2, 4, GHP_TYPE, "secret"))
    assert scan_texts(scanner, texts) == [[], []]


def test_span_across_every_field_masks_each_one(scanner):
    texts = ["ab", "cd", "ef"]
    returning(scanner, Span(1, len(SEPARATOR.join(texts)), GHP_TYPE, "secret"))
    data = {"messages": [{"role": "user", "content": t} for t in texts]}
    counts = redact_payload(data, scanner)
    assert [m["content"] for m in data["messages"]] == [
        f"a[REDACTED:{GHP_TYPE}]",
        f"[REDACTED:{GHP_TYPE}]",
        f"[REDACTED:{GHP_TYPE}]",
    ]
    assert counts == {GHP_TYPE: 3}


def _refused_as(verdict, key: str) -> bool:
    return (verdict.action, verdict.status) == ("refuse", 403) and key in verdict.detail


@pytest.mark.parametrize(
    "extra",
    [
        pytest.param({"metadata": {"note": f"use {FAKE_PASSWORD_VALUE}"}}, id="metadata-value"),
        pytest.param({"metadata": {FAKE_PASSWORD_VALUE: 1}}, id="dict-key"),
        pytest.param(
            {"tools": [{"name": "f", "input_schema": {"enum": [FAKE_PASSWORD_VALUE]}}]},
            id="tool-schema",
        ),
    ],
)
def test_a_copy_in_a_field_the_gate_does_not_redact_is_refused(scanner, extra):
    reports_context_once(scanner)
    body = json.dumps(
        {
            "model": "DeepSeek-V4-Flash",
            "messages": [{"role": "user", "content": FAKE_PASSWORD_LINE}],
            **extra,
        }
    ).encode()
    verdict = inspect(body, policy=_redact_only_policy(), scanner=scanner)
    assert _refused_as(verdict, RESIDUAL)
    assert FAKE_PASSWORD_VALUE.encode() not in verdict.body


def test_a_json_escaped_copy_in_tool_arguments_is_refused(scanner):
    value = "Ab\\z7Lm2Kp9q#W"
    line = reports_context_once(scanner, value=value)
    body = json.dumps(
        {
            "model": "DeepSeek-V4-Flash",
            "messages": [
                {"role": "user", "content": line},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"function": {"name": "login", "arguments": json.dumps({"pw": value})}}
                    ],
                },
            ],
        }
    ).encode()
    verdict = inspect(body, policy=_redact_only_policy(), scanner=scanner)
    assert _refused_as(verdict, RESIDUAL)


@pytest.mark.parametrize(
    ("value", "copy"),
    [
        pytest.param(FAKE_PASSWORD_VALUE, FAKE_PASSWORD_VALUE.lower(), id="lower-case"),
        pytest.param(
            "\u00c5lesund9#Kx7Lm",
            unicodedata.normalize("NFD", "\u00c5lesund9#Kx7Lm"),
            id="nfd",
        ),
        pytest.param(
            FAKE_PASSWORD_VALUE,
            base64.b64encode(FAKE_PASSWORD_VALUE.encode()).decode(),
            id="base64",
        ),
        pytest.param(
            FAKE_PASSWORD_VALUE,
            base64.urlsafe_b64encode(FAKE_PASSWORD_VALUE.encode()).decode().rstrip("="),
            id="base64url",
        ),
        pytest.param(
            FAKE_PASSWORD_VALUE,
            base64.b64encode(f"ci-bot:{FAKE_PASSWORD_VALUE}".encode()).decode(),
            id="base64-inside-basic-auth",
        ),
        pytest.param(
            "Kx7Lm2pq@W9z/+",
            "https://ci-bot:Kx7Lm2pq%40W9z%2F%2b@git.example",
            id="url-encoded",
        ),
        pytest.param(
            FAKE_PASSWORD_VALUE,
            FAKE_PASSWORD_VALUE.encode().hex().upper(),
            id="hex",
        ),
        pytest.param(
            "p@ssW0rd:Qx9Lm",
            "git clone https://u:p%40ssW0rd:Qx9Lm@h/",
            id="url-partly-encoded",
        ),
        pytest.param("abc/def+Qx9Lm4", "?p=abc/def%2BQx9Lm4", id="url-quote-default"),
        pytest.param("Fake&Pw<Qx9Lm4>", "Fake&amp;Pw&lt;Qx9Lm4&gt;", id="html-escaped"),
        pytest.param(
            FAKE_PASSWORD_VALUE,
            textwrap.fill(base64.b64encode(f"x{FAKE_PASSWORD_VALUE}y".encode()).decode(), 7),
            id="base64-wrapped",
        ),
    ],
)
def test_a_changed_copy_is_refused(scanner, value, copy):
    line = reports_context_once(scanner, value=value)
    verdict = inspect(
        two_messages(line, f"again {copy}"), policy=_redact_only_policy(), scanner=scanner
    )
    assert _refused_as(verdict, RESIDUAL)


def test_a_short_redact_only_value_is_refused(scanner):
    line = reports_context_once(scanner, value="hunter2")
    verdict = inspect(chat(line), policy=_redact_only_policy(), scanner=scanner)
    assert _refused_as(verdict, SHORT)


def test_a_redact_only_value_with_white_space_is_refused_as_unlocated(scanner):
    line = reports_context_once(scanner, value="Kx7Lm2pq W9z")
    verdict = inspect(chat(line), policy=_redact_only_policy(), scanner=scanner)
    assert _refused_as(verdict, UNLOCATED)


def test_the_residual_check_walks_deep_nesting_without_recursion(scanner):
    reports_context_once(scanner)
    nested: list = [f"x {FAKE_PASSWORD_VALUE}"]
    for _ in range(400):
        nested = [nested]
    body = json.dumps(
        {
            "model": "DeepSeek-V4-Flash",
            "messages": [{"role": "user", "content": FAKE_PASSWORD_LINE}],
            "metadata": nested,
        }
    ).encode()
    verdict = inspect(body, policy=_redact_only_policy(), scanner=scanner)
    assert _refused_as(verdict, RESIDUAL)


def test_more_distinct_redact_only_values_than_the_cap_is_refused(scanner):
    values = [f"Qx9Lm4Vb{i:04d}" for i in range(MAX_REDACT_VALUES + 1)]
    lines = [f'admin_password = "{v}"' for v in values]

    def spans(text: str) -> list[Span]:
        found: list[Span] = []
        for line, value in zip(lines, values, strict=True):
            at = text.find(line)
            start = at + line.index(value)
            found.append(
                SecretSpan(
                    at, at + len(line), GENERIC_PASSWORD_TYPE, "secret", start, start + len(value)
                )
            )
        return found

    scanner.spans.side_effect = spans
    verdict = inspect(chat("\n".join(lines)), policy=_redact_only_policy(), scanner=scanner)
    assert _refused_as(verdict, TOO_MANY)


def test_a_redact_only_copy_in_instructions_and_tool_descriptions_is_masked(scanner):
    reports_context_once(scanner)
    body = json.dumps(
        {
            "model": "DeepSeek-V4-Flash",
            "instructions": f"use {FAKE_PASSWORD_VALUE}",
            "input": FAKE_PASSWORD_LINE,
            "tools": [
                {"type": "function", "function": {"name": "f", "description": FAKE_PASSWORD_VALUE}}
            ],
        }
    ).encode()
    verdict = inspect(body, policy=_redact_only_policy(), scanner=scanner)
    assert verdict.action == "replace"
    assert FAKE_PASSWORD_VALUE.encode() not in verdict.body


# --------------------------------------------------------------------------- #
# every field: free text is redacted, every other string is scanned
# --------------------------------------------------------------------------- #
def _with(**fields) -> bytes:
    return json.dumps({"model": "DeepSeek-V4-Flash", **fields}).encode()


SCHEMA = {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(
            _with(instructions=f"use {FAKE_GHP}", input="hi"), id="responses-instructions"
        ),
        pytest.param(
            _with(
                input=[
                    {
                        "type": "function_call",
                        "call_id": "call_1",
                        "name": "login",
                        "arguments": json.dumps({"token": FAKE_GHP}),
                    }
                ]
            ),
            id="responses-function-call-arguments",
        ),
        pytest.param(
            _with(
                input=[{"type": "function_call_output", "call_id": "call_1", "output": FAKE_GHP}]
            ),
            id="responses-function-call-output",
        ),
        pytest.param(
            _with(messages=[{"role": "user", "name": FAKE_GHP, "content": "hi"}]),
            id="message-name",
        ),
        pytest.param(
            _with(
                messages=[{"role": "user", "content": "hi"}],
                tools=[
                    {
                        "type": "function",
                        "function": {
                            "name": "f",
                            "description": f"auth with {FAKE_GHP}",
                            "parameters": SCHEMA,
                        },
                    }
                ],
            ),
            id="openai-tool-description",
        ),
        pytest.param(
            _with(
                messages=[{"role": "user", "content": "hi"}],
                tools=[
                    {
                        "type": "function",
                        "function": {
                            "name": "f",
                            "parameters": {
                                "type": "object",
                                "properties": {
                                    "q": {"type": "string", "description": f"e.g. {FAKE_GHP}"}
                                },
                            },
                        },
                    }
                ],
            ),
            id="openai-tool-parameters",
        ),
        pytest.param(
            _with(
                messages=[{"role": "user", "content": "hi"}],
                tools=[{"name": "f", "description": FAKE_GHP, "input_schema": SCHEMA}],
            ),
            id="anthropic-tool-description",
        ),
        pytest.param(
            _with(
                messages=[{"role": "user", "content": "hi"}],
                tools=[
                    {
                        "name": "f",
                        "input_schema": {
                            "type": "object",
                            "properties": {"q": {"type": "string", "enum": [FAKE_GHP]}},
                        },
                    }
                ],
            ),
            id="anthropic-input-schema",
        ),
        pytest.param(
            _with(messages=[{"role": "user", "content": "hi"}], metadata={FAKE_GHP: "x"}),
            id="dict-key",
        ),
        pytest.param(
            _with(messages=[{"role": "user", "content": "hi"}], future_field={"x": [FAKE_GHP]}),
            id="unknown-field",
        ),
    ],
)
def test_a_blocked_secret_in_any_field_is_refused(scanner, body):
    finds(scanner, FAKE_GHP)
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)
    assert FAKE_GHP.encode() not in verdict.body


def test_free_text_in_every_known_field_is_redacted(scanner):
    mail = "jane@example.com"
    body = _with(
        instructions=f"reply to {mail}",
        input=[
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": mail}]},
            {
                "type": "function_call",
                "call_id": "c1",
                "name": "f",
                "arguments": f'{{"to": "{mail}"}}',
            },
            {"type": "function_call_output", "call_id": "c1", "output": f"sent to {mail}"},
        ],
        tools=[
            {"type": "function", "name": "f", "description": f"mails {mail}", "parameters": SCHEMA}
        ],
    )
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert verdict.action == "replace"
    assert mail.encode() not in verdict.body
    assert json.loads(verdict.detail) == {"email": 5}


def test_redaction_changes_only_free_text(scanner):
    # Ids, names, roles, types and schemas go out byte for byte; only the
    # message text with the email in it changes.
    original = {
        "model": "DeepSeek-V4-Flash",
        "messages": [
            {"role": "system", "content": "be brief"},
            {"role": "user", "name": "jane_doe", "content": "mail jane@example.com"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_abc123",
                        "type": "function",
                        "function": {"name": "lookup", "arguments": "{}"},
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "call_abc123", "content": "ok"},
        ],
        "tools": [
            {
                "type": "function",
                "function": {"name": "lookup", "description": "Find a user.", "parameters": SCHEMA},
            }
        ],
        "response_format": {"type": "json_schema", "json_schema": {"name": "r", "schema": SCHEMA}},
    }
    verdict = inspect(json.dumps(original).encode(), policy=EgressPolicy(), scanner=scanner)
    assert verdict.action == "replace"
    redacted = json.loads(verdict.body)
    assert redacted["messages"][1]["content"] == "mail [REDACTED:email]"
    redacted["messages"][1]["content"] = original["messages"][1]["content"]
    assert redacted == original


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(
            _with(messages=[{"role": "user", "name": "jane@example.com", "content": "hi"}]),
            id="message-name",
        ),
        pytest.param(
            _with(
                messages=[{"role": "user", "content": "hi"}],
                tools=[
                    {
                        "name": "f",
                        "input_schema": {
                            "type": "object",
                            "properties": {
                                "to": {
                                    "enum": ["jane@example.com"],
                                    "description": "e.g. test@example.com or +47 41234567",
                                    "examples": ["+47 41234567"],
                                }
                            },
                        },
                    }
                ],
            ),
            id="schema-enum-description-examples",
        ),
        pytest.param(
            _with(messages=[{"role": "user", "content": "hi"}], metadata={"jane@example.com": 1}),
            id="dict-key",
        ),
        pytest.param(_with(input="hi", user="jane@example.com"), id="openai-user"),
        pytest.param(
            _with(
                input=[{"type": "custom_tool_call", "call_id": "c", "input": "jane@example.com"}]
            ),
            id="responses-custom-tool-call",
        ),
        pytest.param(
            _with(prompt={"id": "p1", "variables": {"to": "jane@example.com"}}),
            id="responses-prompt-variables",
        ),
        pytest.param(
            _with(input="hi", metadata={"card": 4111111111111111, "n": 12345678901}),
            id="numbers",
        ),
    ],
)
def test_an_unblocked_finding_in_a_scan_only_string_passes_unchanged(scanner, body):
    # Masking the email would change an identifier, an enum value or a key, and
    # an email is not blocked, so the request goes on as sent.
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert verdict.action == "pass"


def test_a_blocked_corpus_detect_finding_in_a_scan_only_string_is_refused(scanner):
    body = _with(input="hi", metadata={"note": "mail jane@example.com"})
    verdict = inspect(body, policy=EgressPolicy(block_types=frozenset({"email"})), scanner=scanner)
    assert _refused_as(verdict, SCAN_ONLY)
    assert json.loads(verdict.detail.removeprefix("blocked ")) == {"email": 1, SCAN_ONLY: 1}


def test_a_redact_only_finding_in_a_scan_only_string_is_refused(scanner):
    # It cannot be masked in place, so it refuses although its type is not blocked.
    reports_context_once(scanner)
    body = _with(input="hi", metadata={"note": FAKE_PASSWORD_LINE})
    verdict = inspect(body, policy=_redact_only_policy(), scanner=scanner)
    assert _refused_as(verdict, SCAN_ONLY)


def test_an_unblocked_sidecar_finding_in_a_scan_only_string_passes(scanner):
    finds(scanner, SIDECAR_ONLY, SIDECAR_TYPE)
    body = _with(messages=[{"role": "user", "content": "hi"}], metadata={"k": SIDECAR_ONLY})
    verdict = inspect(body, policy=EgressPolicy(block_types=frozenset()), scanner=scanner)
    assert verdict.action == "pass"


def test_a_blocked_number_is_refused(scanner):
    finds(scanner, "98765432109876543210", SIDECAR_TYPE)
    body = _with(input="hi", metadata={"n": 98765432109876543210})
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


PHONE = EgressPolicy(block_types=frozenset({"phone"}))


def test_corpus_detect_matches_do_not_reach_across_scan_only_strings(scanner):
    # Joined, "tel" would be the phone word for the next string's number.
    body = _with(input="hi", metadata={"tel": "", "x": "12345678"})
    assert inspect(body, policy=PHONE, scanner=scanner).action == "pass"


def test_a_finding_among_many_scan_only_strings_is_found_on_its_own(scanner):
    # More strings than one corpus-detect group, the finding in a later group.
    metadata = {f"k{i}": f"v{i}" for i in range(200)}
    metadata["k150"] = "tlf 41234567"
    verdict = inspect(_with(input="hi", metadata=metadata), policy=PHONE, scanner=scanner)
    assert json.loads(verdict.detail.removeprefix("blocked ")) == {"phone": 1, SCAN_ONLY: 1}


# --------------------------------------------------------------------------- #
# replayed reasoning
# --------------------------------------------------------------------------- #
MAIL = "test@example.com"


def _reasoning_bodies(text: str) -> list:
    return [
        pytest.param(
            _with(messages=[{"role": "assistant", "reasoning_content": text, "content": "ok"}]),
            id="reasoning_content",
        ),
        pytest.param(
            _with(messages=[{"role": "assistant", "reasoning": text, "content": "ok"}]),
            id="reasoning",
        ),
        pytest.param(
            _with(messages=[{"role": "assistant", "refusal": text, "content": None}]),
            id="refusal",
        ),
        pytest.param(
            _with(
                messages=[{"role": "assistant", "content": [{"type": "refusal", "refusal": text}]}]
            ),
            id="refusal-part",
        ),
        pytest.param(
            _with(
                input=[
                    {
                        "type": "reasoning",
                        "id": "rs_1",
                        "summary": [{"type": "summary_text", "text": text}],
                    }
                ]
            ),
            id="responses-reasoning-summary",
        ),
    ]


@pytest.mark.parametrize("body", _reasoning_bodies(f"maybe ask {MAIL}"))
def test_an_email_in_replayed_reasoning_is_redacted(scanner, body):
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert verdict.action == "replace"
    assert MAIL.encode() not in verdict.body
    assert json.loads(verdict.detail) == {"email": 1}


@pytest.mark.parametrize("body", _reasoning_bodies(f"use {FAKE_GHP}"))
def test_a_blocked_secret_in_replayed_reasoning_is_refused(scanner, body):
    finds(scanner, FAKE_GHP)
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


def _thinking(text: str) -> bytes:
    block = {"type": "thinking", "thinking": text, "signature": "EqQBCgIYAhIM" + "x" * 40}
    return _with(
        messages=[{"role": "assistant", "content": [block, {"type": "text", "text": "ok"}]}]
    )


def test_an_email_in_an_anthropic_thinking_block_passes_with_its_signature(scanner):
    # The signature covers the thinking text, so the block is never rewritten.
    body = _thinking(f"maybe ask {MAIL}")
    assert inspect(body, policy=EgressPolicy(), scanner=scanner).action == "pass"


def test_a_blocked_secret_in_an_anthropic_thinking_block_is_refused(scanner):
    finds(scanner, FAKE_GHP)
    verdict = inspect(_thinking(f"use {FAKE_GHP}"), policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


def test_malformed_tools_are_scanned_but_not_redacted(policy, scanner):
    assert inspect(_with(tools="x", input="hi"), policy=policy, scanner=scanner).action == "pass"
    assert (
        inspect(_with(tools=["x", 1], input="hi"), policy=policy, scanner=scanner).action == "pass"
    )


# --------------------------------------------------------------------------- #
# inline binary data
# --------------------------------------------------------------------------- #
# Binary data: a PNG signature, then bytes that do not decode to text.
BLOB = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 64).decode()
# A raw key made only of base64 characters.
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def test_inline_binary_data_is_not_sent_to_the_sidecar(policy, scanner):
    body = _with(
        messages=[
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "what is in these?"},
                    {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{BLOB}"}},
                    {"type": "input_audio", "input_audio": {"data": BLOB, "format": "wav"}},
                    {"type": "file", "file": {"file_data": BLOB, "filename": "a.pdf"}},
                    {
                        "type": "image",
                        "source": {"type": "base64", "media_type": "image/png", "data": BLOB},
                    },
                    {
                        "type": "document",
                        "source": {"type": "base64", "media_type": "application/pdf", "data": BLOB},
                    },
                ],
            }
        ],
        input=[
            {
                "type": "message",
                "role": "user",
                "content": [
                    {"type": "input_image", "image_url": f"data:image/jpeg;base64,{BLOB}"},
                    {
                        "type": "input_file",
                        "filename": "b.pdf",
                        "file_data": f"data:application/pdf;base64,{BLOB}",
                    },
                ],
            }
        ],
    )
    verdict = inspect(body, policy=policy, scanner=scanner)
    assert verdict.action == "pass"
    sent = scanner.spans.call_args.args[0]
    assert BLOB[:64] not in sent and "what is in these?" in sent


@pytest.mark.parametrize(
    "part",
    [
        pytest.param(
            {"type": "image_url", "image_url": {"url": f"https://x.example/a.png?t={FAKE_GHP}"}},
            id="http-image-url",
        ),
        pytest.param(
            {"type": "input_image", "image_url": f"data:image/png;base64,{FAKE_GHP}"},
            id="data-url-not-base64",
        ),
        pytest.param(
            {"type": "input_audio", "input_audio": {"data": FAKE_GHP, "format": "wav"}},
            id="audio-not-base64",
        ),
        pytest.param({"type": "file", "file": {"file_data": FAKE_GHP}}, id="file-not-base64"),
        pytest.param(
            {
                "type": "document",
                "source": {"type": "text", "media_type": "text/plain", "data": FAKE_GHP},
            },
            id="text-document-source",
        ),
        pytest.param(
            {"type": "image", "source": {"type": "base64", "data": FAKE_GHP}},
            id="base64-source-not-base64",
        ),
        pytest.param(
            {"type": "input_image", "image_url": f"data:image/png;base64,{FAKE_GHP}x"},
            id="data-url-with-a-broken-base64-length",
        ),
        pytest.param(
            {"type": "input_image", "image_url": f"data:image/png;base64,{FAKE_GHP}!!"},
            id="data-url-with-a-non-base64-character",
        ),
        pytest.param({"type": "other", "data": FAKE_GHP}, id="data-under-an-unknown-parent"),
        pytest.param({"type": "file", "file": {"file_data": AWS_KEY}}, id="short-file-data"),
        pytest.param({"type": "input_file", "file_data": AWS_KEY}, id="short-responses-file-data"),
        pytest.param(
            {"type": "input_audio", "input_audio": {"data": AWS_KEY, "format": "wav"}},
            id="short-audio-data",
        ),
        pytest.param(
            {"type": "image", "source": {"type": "base64", "data": AWS_KEY}},
            id="short-source-data",
        ),
        pytest.param(
            {"type": "text", "text": "x", "image_url": f"data:image/png;base64,{AWS_KEY}"},
            id="image-url-outside-an-input-image-part",
        ),
        pytest.param(
            {"type": "text", "image_url": {"url": f"data:image/png;base64,{AWS_KEY}"}},
            id="image-url-url-outside-an-image-url-part",
        ),
    ],
)
def test_text_under_a_binary_key_is_scanned(scanner, part):
    finds(scanner, AWS_KEY if AWS_KEY in json.dumps(part) else FAKE_GHP)
    body = _with(messages=[{"role": "user", "content": [part]}])
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


def test_a_binary_shape_under_metadata_is_scanned(scanner):
    finds(scanner, AWS_KEY)
    body = _with(input="hi", metadata={"image_url": f"data:image/png;base64,{AWS_KEY}"})
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


# A long base64 blob of text holding a token: binary in shape only.
TOKEN_BLOB = base64.b64encode(f"notes {FAKE_GHP} ".encode() * 10).decode()


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param(
            {"input": "hi", "metadata": {"x": {"type": "input_file", "file_data": TOKEN_BLOB}}},
            id="input-file-shape-in-metadata",
        ),
        pytest.param(
            {
                "messages": [
                    {
                        "role": "user",
                        "content": [{"type": "file", "other": {"file_data": TOKEN_BLOB}}],
                    }
                ]
            },
            id="file-data-outside-the-file-key",
        ),
    ],
)
def test_file_data_outside_a_typed_content_part_is_scanned(scanner, fields):
    assert len(TOKEN_BLOB) >= 256
    finds(scanner, TOKEN_BLOB)
    verdict = inspect(_with(**fields), policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


# --------------------------------------------------------------------------- #
# inline text attachments
# --------------------------------------------------------------------------- #
# A .env file holding a token, long enough to be taken for binary data bare.
ENV_TEXT = "# service settings\n" * 12 + f"GITHUB_TOKEN={FAKE_GHP}\n"
ENV_B64 = base64.b64encode(ENV_TEXT.encode()).decode()


def _content(*parts) -> bytes:
    return _with(messages=[{"role": "user", "content": [{"type": "text", "text": "hi"}, *parts]}])


def _anthropic_source(part_type: str, media_type: str, data: str) -> dict:
    return {
        "type": part_type,
        "source": {"type": "base64", "media_type": media_type, "data": data},
    }


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(
            _content(
                {"type": "image_url", "image_url": {"url": f"data:text/plain;base64,{ENV_B64}"}}
            ),
            id="image-url-text-data-url",
        ),
        pytest.param(
            _content({"type": "input_audio", "input_audio": {"data": ENV_B64, "format": "wav"}}),
            id="input-audio-data",
        ),
        pytest.param(
            _content({"type": "file", "file": {"file_data": ENV_B64, "filename": ".env"}}),
            id="file-data-bare",
        ),
        pytest.param(
            _content(
                {"type": "file", "file": {"file_data": f"data:application/json;base64,{ENV_B64}"}}
            ),
            id="file-data-json-data-url",
        ),
        pytest.param(
            _content(_anthropic_source("document", "text/plain", ENV_B64)),
            id="anthropic-text-document",
        ),
        pytest.param(
            _content(_anthropic_source("image", "image/png", ENV_B64)),
            id="anthropic-image-holding-text",
        ),
        pytest.param(
            _with(
                input=[
                    {
                        "type": "message",
                        "role": "user",
                        "content": [
                            {"type": "input_file", "file_data": f"data:;base64,{ENV_B64}"},
                        ],
                    }
                ]
            ),
            id="responses-input-file-untyped-data-url",
        ),
        pytest.param(
            _with(
                input=[
                    {
                        "type": "message",
                        "role": "user",
                        "content": [
                            {"type": "input_image", "image_url": f"data:text/csv;base64,{ENV_B64}"}
                        ],
                    }
                ]
            ),
            id="responses-input-image-csv",
        ),
    ],
)
def test_a_secret_in_a_base64_text_attachment_is_refused(scanner, body):
    finds(scanner, FAKE_GHP)
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')
    sent = scanner.spans.call_args.args[0]
    assert ENV_TEXT in sent and ENV_B64 not in sent


def test_a_private_key_in_a_text_attachment_is_found_by_corpus_detect(scanner):
    data = base64.b64encode(f"notes\n{FAKE_PRIVATE_KEY}\n".encode() * 2).decode()
    verdict = inspect(
        _content(_anthropic_source("document", "text/plain", data)),
        policy=EgressPolicy(),
        scanner=scanner,
    )
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')
    assert "private_key" in verdict.detail


def test_a_redact_only_value_in_a_text_attachment_is_refused(scanner):
    text = f"{FAKE_PASSWORD_LINE}\n" * 8
    reports_context_once(scanner)
    body = _content(
        {"type": "file", "file": {"file_data": base64.b64encode(text.encode()).decode()}}
    )
    verdict = inspect(body, policy=_redact_only_policy(), scanner=scanner)
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')


def test_an_unblocked_finding_in_a_text_attachment_passes_unchanged(scanner):
    data = base64.b64encode(b"mail alice@example.org about it\n" * 10).decode()
    body = _content({"type": "file", "file": {"file_data": data}})
    assert inspect(body, policy=EgressPolicy(), scanner=scanner).action == "pass"


# Starts like a PNG (0x89 is not valid UTF-8) and holds no NUL byte.
PNG_LIKE = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(1, 256)) * 16).decode()


def test_binary_data_is_not_decoded_as_text(policy, scanner):
    body = _content(
        _anthropic_source("image", "image/png", PNG_LIKE),
        {"type": "input_audio", "input_audio": {"data": BLOB, "format": "wav"}},
        {"type": "file", "file": {"file_data": f"data:application/pdf;base64,{PNG_LIKE}"}},
        {"type": "image_url", "image_url": {"url": "data:text/plain;base64,"}},
    )
    assert inspect(body, policy=policy, scanner=scanner).action == "pass"
    sent = scanner.spans.call_args.args[0]
    assert "PNG" not in sent and PNG_LIKE[:64] not in sent and BLOB[:64] not in sent


def test_a_payload_sent_twice_is_decoded_once_with_its_text_type(scanner):
    # Not valid UTF-8: only the declared text type makes it text.
    data = base64.b64encode(f"\xff {FAKE_GHP}\n".encode("latin-1") * 10).decode()
    finds(scanner, FAKE_GHP)
    body = _content(
        _anthropic_source("document", "text/plain", data),
        _anthropic_source("image", "image/png", data),
    )
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')
    assert scanner.spans.call_args.args[0].count(FAKE_GHP) == 10


def test_a_character_cut_at_the_sniff_end_is_still_text(scanner):
    # 3071 ASCII bytes, then a 2-byte character across the 3072-byte sample.
    text = "x" * 3071 + "\u00e9" + f" {FAKE_GHP}"
    finds(scanner, FAKE_GHP)
    body = _content(
        {"type": "file", "file": {"file_data": base64.b64encode(text.encode()).decode()}}
    )
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')


def test_text_attachments_over_the_decode_limit_are_refused(scanner):
    body = _content(
        {"type": "file", "file": {"file_data": ENV_B64}},
        _anthropic_source("document", "text/plain", base64.b64encode(b"y" * 300).decode()),
    )
    limit = len(ENV_TEXT) + 100
    verdict = inspect(body, policy=EgressPolicy(decode_max_bytes=limit), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 413)
    assert verdict.detail == "too_large_to_scan"
    scanner.spans.assert_not_called()


def _file(data: str) -> dict:
    return {"type": "file", "file": {"file_data": data}}


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


# Text before the token that UTF-16 does not write with NUL bytes.
CJK = "\u65e5\u672c\u8a9e" * 100


@pytest.mark.parametrize(
    ("part", "decoded"),
    [
        pytest.param(
            _file(_b64(("# caf\u00e9\n" + ENV_TEXT).encode("cp1252"))), ENV_TEXT, id="cp1252"
        ),
        pytest.param(_file(_b64(ENV_TEXT.encode("utf-16"))), ENV_TEXT, id="utf-16-bom"),
        pytest.param(_file(_b64(codecs.BOM_UTF8 + ENV_TEXT.encode())), ENV_TEXT, id="utf-8-bom"),
        pytest.param(_file(_b64(ENV_TEXT.encode("utf-16-le"))), ENV_TEXT, id="utf-16-le-nul"),
        pytest.param(_file(_b64(ENV_TEXT.encode("utf-16-be"))), ENV_TEXT, id="utf-16-be-nul"),
        pytest.param(
            _file(
                "data:text/plain;charset=UTF-16LE;base64,"
                + _b64((CJK + ENV_TEXT).encode("utf-16-le"))
            ),
            ENV_TEXT,
            id="utf-16-by-charset",
        ),
        pytest.param(
            _file("data:;charset=bogus;base64," + _b64(ENV_TEXT.encode())),
            ENV_TEXT,
            id="unknown-charset",
        ),
        pytest.param(
            _file("data:text/plain;charset=base64;base64," + _b64(ENV_TEXT.encode())),
            ENV_TEXT,
            id="charset-not-a-text-encoding",
        ),
        pytest.param(_file(_b64(b"\0" + ENV_TEXT.encode())), ENV_TEXT, id="nul-first"),
        pytest.param(
            _file(_b64(b"\x89PNG\r\n\x1a\n" + ENV_TEXT.encode())), ENV_TEXT, id="png-magic"
        ),
        pytest.param(
            _anthropic_source(
                "image",
                "image/png",
                _b64(b"\x89PNG\r\n\x1a\n" + ENV_TEXT.encode() * 40),
            ),
            ENV_TEXT,
            id="png-magic-long",
        ),
        pytest.param(
            {
                "type": "tool_result",
                "content": [_anthropic_source("document", "text/plain", ENV_B64)],
            },
            ENV_TEXT,
            id="tool-result-document",
        ),
    ],
)
def test_text_in_any_encoding_or_behind_a_signature_is_scanned(scanner, part, decoded):
    finds(scanner, FAKE_GHP)
    verdict = inspect(_content(part), policy=EgressPolicy(), scanner=scanner)
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')
    assert decoded in scanner.spans.call_args.args[0]


@pytest.mark.parametrize("label", ["utf-16", "utf-32", "cp037", "utf-7"])
def test_a_wrong_charset_label_does_not_hide_ascii_text(scanner, label):
    finds(scanner, FAKE_GHP)
    body = _with(
        messages=[
            {
                "role": "user",
                "content": [
                    {
                        "type": "file",
                        "file": {
                            "filename": "a.env",
                            "file_data": f"data:text/plain;charset={label};base64,{ENV_B64}",
                        },
                    }
                ],
            }
        ]
    )
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')
    assert ENV_TEXT in scanner.spans.call_args.args[0]


def test_a_utf_16_start_does_not_hide_utf_8_text_after_it(scanner):
    raw = ("x" * 300).encode("utf-16-le") + ENV_TEXT.encode()
    finds(scanner, FAKE_GHP)
    verdict = inspect(_content(_file(_b64(raw))), policy=EgressPolicy(), scanner=scanner)
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')


def _wrap(encoded: str, width: int) -> str:
    return "\n".join(encoded[i : i + width] for i in range(0, len(encoded), width))


PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
# Binary noise for the start sample, then text to the end.
NOISE_THEN_TEXT = _b64(PNG_MAGIC + random.Random(3072).randbytes(3072) + ENV_TEXT.encode() * 1000)


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param(NOISE_THEN_TEXT + "\n", id="trailing-newline"),
        pytest.param(NOISE_THEN_TEXT.rstrip("="), id="padding-dropped"),
        pytest.param(_wrap(NOISE_THEN_TEXT, 97), id="97-character-lines"),
    ],
)
def test_a_loose_payload_is_sampled_at_its_middle_and_end(scanner, payload):
    assert NOISE_THEN_TEXT.endswith("=")
    finds(scanner, FAKE_GHP)
    body = _content({"type": "image_url", "image_url": {"url": f"data:image/png;base64,{payload}"}})
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')


def test_a_wrapped_image_is_skipped(scanner):
    wrapped = _wrap(_b64(b"\xff\xd8\xff\xe0" + NOISE), 97)
    body = _content(
        {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{wrapped}"}}
    )
    assert inspect(body, policy=EgressPolicy(), scanner=scanner).action == "pass"
    assert "\n" not in scanner.spans.call_args.args[0].replace(SEPARATOR, "")


def test_a_payload_scanned_as_written_counts_towards_the_decode_limit(scanner):
    body = _content({"type": "image_url", "image_url": {"url": f"data:image/png;base64,{AWS_KEY}"}})
    verdict = inspect(body, policy=EgressPolicy(decode_max_bytes=20), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 413)


def test_a_url_safe_unpadded_wrapped_data_url_is_decoded(scanner):
    text = ENV_TEXT + "# >>>?\n"
    encoded = base64.urlsafe_b64encode(text.encode()).decode()
    assert ("-" in encoded or "_" in encoded) and encoded.endswith("=")
    wrapped = "\n".join(encoded.rstrip("=")[i : i + 76] for i in range(0, len(encoded), 76))
    finds(scanner, FAKE_GHP)
    verdict = inspect(
        _content(_file(f"data:text/plain;base64,{wrapped}")), policy=EgressPolicy(), scanner=scanner
    )
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')
    assert text in scanner.spans.call_args.args[0]


def test_a_short_data_url_that_is_not_text_is_also_scanned_as_written(scanner):
    finds(scanner, AWS_KEY)
    body = _content({"type": "image_url", "image_url": {"url": f"data:image/png;base64,{AWS_KEY}"}})
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert _refused_as(verdict, f'"{ATTACHMENT}": 1')


# Seeded, so the bytes are the same in each run; they do not decode to text.
NOISE = random.Random(1185).randbytes(24000)


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(
            b"%PDF-1.7\n" + b"1 0 obj << /Type /Catalog >> endobj\n" * 30 + NOISE, id="pdf"
        ),
        pytest.param(b"\xff\xd8\xff\xe0" + NOISE, id="jpeg"),
        pytest.param(b"\0\0\0\x18ftypheic" + NOISE, id="heic"),
        pytest.param(b"ID3\x04" + NOISE, id="mp3-id3"),
        pytest.param(b"\xff\xfb\x90" + NOISE, id="mp3-frame"),
        pytest.param(b"RIFF\x24\x08\0\0WAVEfmt " + NOISE, id="wav"),
        pytest.param(b"PK\x03\x04" + NOISE, id="docx"),
    ],
)
def test_real_binary_data_is_skipped(scanner, raw):
    body = _content(
        {"type": "file", "file": {"file_data": f"data:application/octet-stream;base64,{_b64(raw)}"}}
    )
    assert inspect(body, policy=EgressPolicy(), scanner=scanner).action == "pass"
    sent = scanner.spans.call_args.args[0]
    assert "Catalog" not in sent and _b64(raw)[:64] not in sent


def test_a_content_list_outside_a_message_holds_no_parts(scanner):
    finds(scanner, TOKEN_BLOB)
    body = _with(
        input="hi",
        metadata={"content": [{"type": "file", "file": {"file_data": TOKEN_BLOB}}]},
    )
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert _refused_as(verdict, SCAN_ONLY)


def test_a_large_image_is_not_held_to_the_decode_limit(scanner):
    body = _content(_anthropic_source("image", "image/png", PNG_LIKE))
    verdict = inspect(body, policy=EgressPolicy(decode_max_bytes=16), scanner=scanner)
    assert verdict.action == "pass"


def test_the_decode_limit_is_the_sidecar_size_limit():
    config = Settings(scan_gate_secretscan_max_bytes=1234)
    assert EgressPolicy.from_settings(config).decode_max_bytes == 1234


# --------------------------------------------------------------------------- #
# numbers
# --------------------------------------------------------------------------- #
def test_a_long_float_is_scanned_with_all_its_digits(scanner):
    digits = "123456789012345678901234.5"
    finds(scanner, digits, SIDECAR_TYPE)
    body = b'{"model": "m", "input": "hi", "metadata": {"n": ' + digits.encode() + b"}}"
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert (verdict.action, verdict.status) == ("refuse", 403)


@pytest.mark.parametrize("number", ["1e400", "-1e400", "NaN", "Infinity", "-Infinity"])
def test_a_non_finite_number_is_refused(scanner, number):
    # Refused even with PASS_UNPARSEABLE: the body is JSON a provider would read.
    body = b'{"model": "m", "input": "hi", "temperature": ' + number.encode() + b"}"
    verdict = inspect(body, policy=EgressPolicy(pass_unparseable=True), scanner=scanner)
    assert (verdict.action, verdict.status, verdict.detail) == (
        "refuse",
        403,
        "non_finite_number",
    )
    scanner.spans.assert_not_called()


def test_numbers_keep_their_source_text_on_the_replace_path(scanner):
    body = (
        b'{"model": "m", "temperature": 0.70, "top_p": 1E-3, "n": 2, '
        b'"x": [1.0, "0.70"], "input": "mail jane@example.com"}'
    )
    verdict = inspect(body, policy=EgressPolicy(), scanner=scanner)
    assert verdict.action == "replace"
    assert verdict.body == (
        b'{"model": "m", "temperature": 0.70, "top_p": 1E-3, "n": 2, '
        b'"x": [1.0, "0.70"], "input": "mail [REDACTED:email]"}'
    )


def test_dumps_refuses_a_value_json_cannot_write():
    with pytest.raises(TypeError):
        dumps({"x": object()})
