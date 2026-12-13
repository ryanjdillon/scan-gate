"""The egress policy: what may leave the network in an LLM request body.

Gateway-neutral. :func:`inspect` takes a request body (and the calling client's
id, when the gateway forwards one) and returns a :class:`Verdict`: pass it
unchanged, replace it with a redacted body, or refuse it with a status code. The
protocol adapters in this package translate a verdict onto their wire format;
nothing here knows about Envoy, gRPC, or HTTP framing.

The policy, in order:

1. A body that is not a JSON object cannot be inspected. ``pass_unparseable``
   passes it through (multipart audio uploads take this path); otherwise it is
   refused. A body the gateway marks as not ``complete`` (a chunk of a larger
   body) is always refused instead: a fragment of JSON is unparseable, so
   passing it would send a streamed request out unscanned. A body with a
   non-finite number (``NaN``, ``Infinity``, or one too large for a float) is
   always refused (``non_finite_number``). Other numbers keep their source text
   (:class:`Number`), so a scan sees every digit and a rewritten body writes
   them back unchanged.
2. A request for a model in ``skip_models`` passes unscanned: it is served
   locally and never leaves the network. The list is exact names, so a typo can
   only make the gate scan more.
3. A batch client (``batch_clients``) may not send a body over
   ``batch_max_bytes`` to a scanned model. Batch jobs must cap their input before
   sending; this refuses an uncapped one (413) before it reaches a provider.
4. Every string in the body, dict keys included, is scanned by corpus-detect
   and the Betterleaks sidecar (one sidecar call per body), except an inline
   base64 payload under a known key (:func:`_inline_payload`); numbers are
   scanned as text. A payload that is text is decoded and its text scanned
   instead; a blocked or redact-only finding there refuses (403,
   :data:`ATTACHMENT`), and a text payload over ``decode_max_bytes`` refuses
   (413, ``too_large_to_scan``). Image, audio and other binary data is
   skipped. Free text is redacted (:func:`_text_slots`). Every other string is
   only scanned: a rewrite there could break the request, so a finding in it
   that would refuse or that cannot be masked refuses the request (403,
   :data:`SCAN_ONLY`), and any other finding there passes. A finding whose
   type is in ``block_types`` (an entry ending in ``*`` matches a prefix)
   refuses the request (403) instead, unless the type is in
   ``redact_only_types``: such a finding stays redacted and the request goes on.
   The sidecar often reports a redact-only rule over its context
   (``password: "value"``), so the captured value itself is masked wherever
   it appears in the message text. The request is refused instead when the
   sidecar cannot give that value (:data:`UNLOCATED`), when the value is
   shorter than :data:`MIN_REDACT_LEN` (:data:`SHORT`), or when a copy of it
   is still in the body after redaction (:data:`RESIDUAL`). A body whose text
   is over the sidecar's size limit is refused (413, ``too_large_to_scan``)
   without being sent.

An exception raised while inspecting is not a step of the policy: the adapter
always refuses it, whatever ``pass_unparseable`` says. Any sidecar failure is
such an exception, so a body the sidecar did not fully scan never passes.

Only detection *types and counts* are logged, never a matched value or a body.
"""

from __future__ import annotations

import base64
import codecs
import html
import json
import logging
import math
import re
import secrets
import unicodedata
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from corpus_detect import Span, detect_spans, redact

from ..config import Settings, get_settings
from .secretscan import TYPE_PREFIX, SecretScanner, SecretScanTooLarge, SecretSpan

log = logging.getLogger(__name__)

#: The count key for a redact-only finding whose secret value the sidecar
#: could not give. Its other copies could not be masked, so it always refuses.
UNLOCATED = "secret:unlocated"

#: The count key for a redact-only value shorter than :data:`MIN_REDACT_LEN`.
#: A short value also matches common words and numbers, so masking it corrupts
#: text, and its changed forms are easy to miss. It always refuses.
SHORT = "secret:short"

#: The shortest redact-only value that is masked instead of refused.
MIN_REDACT_LEN = 8

#: The count key for a redact-only value that is still in the body after
#: redaction. Only free text is redacted, so a copy can stay in a changed form
#: (see :func:`residual_values`) or in a binary payload. It always refuses. A
#: value split into parts or hidden on purpose is not found: the gate stops
#: accidental copies, not a sender who hides a value.
RESIDUAL = "secret:residual"

#: The count key for a body with more than :data:`MAX_REDACT_VALUES` distinct
#: redact-only values. The residual check costs one pass over the body for
#: each value, so a body with many values always refuses.
TOO_MANY = "secret:too_many"

#: The most distinct redact-only values that one body may carry.
MAX_REDACT_VALUES = 32

#: The count key for a body with a blocked or redact-only finding in a
#: scan-only string: a dict key, an id, a name, a model, a JSON schema, a
#: number, or a field the gate does not know. Redaction would change such a
#: string and could break the request, so the finding cannot be masked. It
#: always refuses. A finding of any other type there (an email in a schema
#: example) is not counted, and the request passes.
SCAN_ONLY = "scan_only"

#: The count key for a body with a blocked or redact-only finding in the
#: decoded text of an inline payload (a text file sent as base64). The payload
#: is the file the sender attached, so the gate does not change it: a masked
#: value would change the file's bytes and length without the sender seeing
#: it. Such a finding cannot be masked, so it always refuses, as in a scan-only
#: string; a finding of any other type there is not counted.
ATTACHMENT = "attachment"

#: The largest decoded text of all inline text payloads of one body, by
#: default: the sidecar's default size limit, which this text counts towards.
DECODE_MAX_BYTES = 8 * 1024 * 1024

#: How many scan-only strings corpus-detect checks in one call before it checks
#: each string of a group with a finding on its own; see :func:`_scan_only_spans`.
_DETECT_GROUP = 64

#: The shortest bare base64 value that is taken for binary data. A shorter one
#: is scanned, since a raw token can be made only of base64 characters.
MIN_BINARY_LEN = 256


def _names(csv: str) -> frozenset[str]:
    return frozenset(t.strip() for t in csv.split(",") if t.strip())


@dataclass(frozen=True)
class EgressPolicy:
    """The tunable parts of the policy; see the module docstring for the order."""

    pass_unparseable: bool = False
    block_types: frozenset[str] = frozenset({"private_key", "secret:betterleaks:*"})
    redact_only_types: frozenset[str] = field(default_factory=frozenset)
    skip_models: frozenset[str] = field(default_factory=frozenset)
    batch_clients: frozenset[str] = field(default_factory=frozenset)
    batch_max_bytes: int = 65536
    decode_max_bytes: int = DECODE_MAX_BYTES

    @classmethod
    def from_settings(cls, config: Settings | None = None) -> EgressPolicy:
        """Build the policy from ``CORPUS_SCAN_GATE_*`` settings (default: the loaded ones)."""
        config = config or get_settings()
        return cls(
            pass_unparseable=config.pass_unparseable,
            block_types=_names(config.scan_gate_block_types),
            redact_only_types=_names(config.scan_gate_redact_only_types),
            skip_models=_names(config.scan_gate_skip_models),
            batch_clients=_names(config.scan_gate_batch_clients),
            batch_max_bytes=config.scan_gate_batch_max_bytes,
            decode_max_bytes=config.scan_gate_secretscan_max_bytes,
        )

    def blocks(self, entity_type: str) -> bool:
        """Whether a finding of ``entity_type`` refuses the request.

        A ``block_types`` entry matches a type exactly, or, ending in ``*``,
        every type starting with what comes before it. A type in
        ``redact_only_types`` (exact names) is never blocked; it is redacted.
        """
        if entity_type in self.redact_only_types:
            return False
        return any(
            entity_type.startswith(entry[:-1]) if entry.endswith("*") else entity_type == entry
            for entry in self.block_types
        )

    def blocks_every(self, prefix: str) -> bool:
        """Whether every type starting with ``prefix`` is blocked: some entry
        ending in ``*`` matches a prefix of it."""
        return any(
            entry.endswith("*") and prefix.startswith(entry[:-1]) for entry in self.block_types
        )


def warn_if_secrets_unblocked(config: Settings) -> None:
    """Log once at startup when the sidecar is on but its findings are not blocked.

    ``block_types`` replaces its default when set, so a deployment can drop
    ``secret:betterleaks:*`` without meaning to; its secrets are then redacted
    and the request still leaves.
    """
    if config.scan_gate_secretscan_enabled and not EgressPolicy.from_settings(
        config
    ).blocks_every(TYPE_PREFIX):
        log.warning(
            "egress: CORPUS_SCAN_GATE_BLOCK_TYPES does not cover %s*; Betterleaks findings "
            "will be redacted, not blocked",
            TYPE_PREFIX,
        )


@dataclass(frozen=True)
class Verdict:
    """The outcome for one request body.

    ``action`` is ``"pass"`` (forward unchanged), ``"replace"`` (forward ``body``
    instead), or ``"refuse"`` (answer ``status`` with ``body`` and stop).
    ``detail`` is a value-free summary for logs and proxy access logs.
    """

    action: str
    status: int = 200
    body: bytes = b""
    detail: str = ""


PASS = Verdict("pass")


def refusal(status: int, error_type: str, message: str, detail: str) -> Verdict:
    """A refusing verdict with an OpenAI-style JSON error body."""
    body = json.dumps({"error": {"type": error_type, "message": message}}).encode()
    return Verdict("refuse", status=status, body=body, detail=detail)


#: Joins a request's texts into the one text sent to the secret scanner. A
#: newline ends a token for every Betterleaks rule, so a secret inside one field
#: is matched as it would be alone.
SEPARATOR = "\n\n"

#: Where a text sits in the parsed body: its container and its key or index.
_Slot = tuple[Any, Any]


def _field_slots(container: dict[str, Any], key: str, slots: list[_Slot]) -> None:
    """Collect ``container[key]``'s text: a string, a list of strings, or parts."""
    value = container.get(key)
    if isinstance(value, str):
        slots.append((container, key))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            if isinstance(item, str):
                slots.append((value, i))
            elif isinstance(item, dict):
                _part_slots(item, slots)


def _value_slots(obj: dict[str, Any] | list[Any], slots: list[_Slot]) -> None:
    """Collect every string inside *obj*, walking dicts and lists."""
    items = obj.items() if isinstance(obj, dict) else enumerate(obj)
    for key, value in items:
        if isinstance(value, str):
            slots.append((obj, key))
        elif isinstance(value, (dict, list)):
            _value_slots(value, slots)


def _part_slots(part: dict[str, Any], slots: list[_Slot]) -> None:
    """Collect one structured content part's text: its ``text``, nested ``content``
    (an Anthropic ``tool_result`` carries its own string or part list), a
    ``tool_use`` part's ``input`` arguments, a Responses ``function_call``
    item's ``arguments`` or ``function_call_output`` item's ``output``, a
    Responses ``reasoning`` item's ``summary`` parts, and a ``refusal`` part.

    An Anthropic ``thinking`` block is left to the scan-only walk: its
    ``signature`` covers the text, so a rewrite would break it."""
    for key in ("text", "content", "arguments", "output", "summary", "refusal"):
        _field_slots(part, key, slots)
    if isinstance(part.get("input"), dict):
        _value_slots(part["input"], slots)


def _tool_slots(tools: Any, slots: list[_Slot]) -> None:
    """Collect each tool's description: Anthropic ``tools[].description`` and
    OpenAI ``tools[].function.description``. A schema is left to the scan-only
    walk, since its strings include keywords, enum values and names."""
    for tool in tools if isinstance(tools, list) else []:
        if not isinstance(tool, dict):
            continue
        for owner in (tool, tool.get("function")):
            if isinstance(owner, dict) and isinstance(owner.get("description"), str):
                slots.append((owner, "description"))


def _text_slots(data: dict[str, Any]) -> list[_Slot]:
    """Every free-text field of a model request body: the strings that
    :func:`redact_payload` may rewrite."""
    slots: list[_Slot] = []
    for key in ("system", "instructions", "input", "prompt"):
        _field_slots(data, key, slots)
    _tool_slots(data.get("tools"), slots)
    messages = data.get("messages")
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, dict):
                continue
            # Replayed reasoning is free text: a scan-only email there would
            # otherwise refuse every later turn of a session.
            for key in ("content", "reasoning_content", "reasoning", "refusal"):
                _field_slots(message, key, slots)
            calls = message.get("tool_calls")
            for call in calls if isinstance(calls, list) else []:
                function = call.get("function") if isinstance(call, dict) else None
                if isinstance(function, dict):
                    _field_slots(function, "arguments", slots)
    return slots


#: Standard base64, as OpenAI and Anthropic take inline binary data. The URL-safe
#: alphabet is left out: ``_`` and ``-`` are common in tokens, so such a value
#: is scanned. A ``data:`` URL payload may also use :data:`_LOOSE_BASE64`.
_BASE64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")

#: Base64 as a ``data:`` URL may carry it: the URL-safe alphabet too, white
#: space and line breaks, and padding left out.
_LOOSE_BASE64 = re.compile(r"[A-Za-z0-9+/_\- \t\r\n]*(?:=[ \t\r\n]*){0,2}")

#: A ``data:`` URL with a base64 payload; the payload starts at ``end()``.
_DATA_URL = re.compile(r"data:[^,]*;base64,")


#: An inline payload: its base64 text, its declared media type in lower case,
#: and its declared ``charset`` (each ``""`` when the request gives none).
_Blob = tuple[str, str, str]


def _is_base64(value: str) -> bool:
    return len(value) % 4 == 0 and _BASE64.fullmatch(value) is not None


def _is_loose_base64(value: str) -> bool:
    if _LOOSE_BASE64.fullmatch(value) is None:
        return False
    data = len(value) - sum(map(value.count, _SPACE + "="))
    return data % 4 != 1


def _data_url(value: str) -> _Blob | None:
    """The payload, media type and charset of a ``data:`` URL with a base64 payload."""
    header = _DATA_URL.match(value)
    if header is None or not _is_loose_base64(payload := value[header.end() :]):
        return None
    media_type, *params = value[5 : header.end()].split(";")
    charset = next(
        (p.split("=", 1)[1] for p in params if p.strip().lower().startswith("charset=")), ""
    )
    return payload, media_type.strip().lower(), charset.strip().strip('"').lower()


def _blob(value: str) -> _Blob | None:
    """A ``data:`` URL with a base64 payload, or long bare base64 (no media type)."""
    if (found := _data_url(value)) is not None:
        return found
    return (value, "", "") if len(value) >= MIN_BINARY_LEN and _is_base64(value) else None


#: The keys whose list holds content parts: a message's or item's ``content``,
#: and a Responses ``function_call_output`` item's ``output``; see
#: :func:`_scan_only_texts`.
_PART_LISTS = frozenset({"content", "output"})


#: The Anthropic content parts whose ``source`` may hold base64 data.
_SOURCES = (("image", "source"), ("document", "source"))


def _inline_payload(
    container: dict[str, Any], key: str, holder: Any, slot: Any, value: str, parts: set[int]
) -> _Blob | None:
    """The inline payload that ``container[key]`` holds, or ``None``.
    ``container`` is ``holder[slot]``, when a dict holds it, and ``parts``
    holds the ``id`` of each content part (see :func:`_scan_only_texts`).

    The string itself is not scanned: base64 image, audio or file data would
    only fill the sidecar's size limit and match high-entropy rules. Its text
    is decoded and scanned instead, when it is text
    (:func:`_attachment_texts`). Only these content-part shapes hold a
    payload, and only when the value is a ``data:`` URL with a base64 payload
    or, where noted, bare base64 of at least :data:`MIN_BINARY_LEN`
    characters. The part must be a real content part whose ``type`` names the
    shape, so the same keys elsewhere (``metadata``) are scanned as strings.
    Anything else under these keys, and binary data in any other shape, is
    scanned as a string:

    - OpenAI chat ``image_url`` part's ``image_url.url`` and Responses
      ``input_image`` part's ``image_url``: a ``data:`` URL;
    - OpenAI chat ``file`` part's ``file.file_data`` and Responses
      ``input_file`` part's ``file_data``: also bare base64;
    - OpenAI ``input_audio`` part's ``input_audio.data``: bare base64;
    - Anthropic ``image`` and ``document`` part's ``source.data`` with
      ``source.type`` ``base64``: bare base64, typed by ``source.media_type``.
    """
    own = container.get("type") if id(container) in parts else None
    outer = (holder.get("type"), slot) if id(holder) in parts else None
    if key == "image_url":
        return _data_url(value) if own == "input_image" else None
    if key == "url":
        return _data_url(value) if outer == ("image_url", "image_url") else None
    if key == "file_data":
        return _blob(value) if own == "input_file" or outer == ("file", "file") else None
    if key == "data" and outer == ("input_audio", "input_audio"):
        return _blob(value)
    if key == "data" and container.get("type") == "base64" and outer in _SOURCES:
        found = _blob(value)
        media_type = container.get("media_type")
        if found is not None and not found[1] and isinstance(media_type, str):
            return found[0], media_type.strip().lower(), found[2]
        return found
    return None


#: The media types, besides ``text/*`` and ``+json`` / ``+xml`` types, whose
#: payload is always decoded as text.
_TEXT_TYPES = frozenset(
    {
        "application/json",
        "application/x-ndjson",
        "application/jsonl",
        "application/xml",
        "application/yaml",
        "application/x-yaml",
        "application/toml",
        "application/javascript",
        "application/ecmascript",
        "application/sql",
        "application/csv",
        "application/graphql",
        "application/x-sh",
        "application/x-httpd-php",
        "application/x-www-form-urlencoded",
    }
)

#: The first bytes of the binary formats that are sent inline: images (PNG,
#: JPEG, GIF, WebP, BMP, TIFF), audio (WAV, OGG, FLAC, MP3 with an ID3 tag),
#: video (WebM, Matroska), PDF, ZIP (with Office files), old Office files,
#: gzip and 7z. MP3 and AAC frames (``0xFFF?``) and ISO media (``ftyp`` at
#: byte 4: MP4, MOV, HEIC, AVIF) are matched in :func:`_has_signature`.
_SIGNATURES = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"RIFF",
    b"BM",
    b"II*\x00",
    b"MM\x00*",
    b"OggS",
    b"fLaC",
    b"ID3",
    b"\x1a\x45\xdf\xa3",
    b"%PDF-",
    b"PK\x03\x04",
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    b"\x1f\x8b",
    b"7z\xbc\xaf\x27\x1c",
)

#: How many base64 characters each sample of a payload holds; see
#: :func:`_samples`.
_SNIFF_CHARS = 4096

#: The white space that a loose ``data:`` URL payload may hold.
_SPACE = " \t\r\n"

#: The share of characters in a sample, decoded as text, that must be printable
#: or white space for a payload with a binary signature to count as text.
#: Compressed image and audio data reaches about 0.4.
_TEXT_SHARE = 0.8


def _is_text_type(media_type: str) -> bool:
    return (
        media_type.startswith("text/")
        or media_type in _TEXT_TYPES
        or media_type.endswith(("+json", "+xml"))
    )


def _has_signature(raw: bytes) -> bool:
    return (
        raw.startswith(_SIGNATURES)
        or raw[4:8] == b"ftyp"
        or (len(raw) > 1 and raw[0] == 0xFF and raw[1] & 0xF0 == 0xF0)
    )


def _b64decode(payload: str) -> bytes:
    """Decode a payload that :func:`_is_base64` or :func:`_is_loose_base64` accepts."""
    if not _is_base64(payload):
        payload = "".join(payload.split()).rstrip("=").replace("-", "+").replace("_", "/")
        payload += "=" * (-len(payload) % 4)
    return base64.b64decode(payload)


def _window(payload: str, at: int, width: int) -> bytes:
    """Decode ``width`` characters of ``payload`` from ``at``, with white space
    removed and URL-safe characters mapped. The window starts on a whole
    8-character group of the payload's data (so UTF-16 text decodes in step)
    and stops at the last whole 4-character group."""
    before = at - sum(payload.count(c, 0, at) for c in _SPACE) if at else 0
    chunk = "".join(payload[at : at + width].split()).rstrip("=")
    chunk = chunk.replace("-", "+").replace("_", "/")[-before % 8 :]
    return base64.b64decode(chunk[: len(chunk) // 4 * 4])


def _samples(payload: str) -> list[bytes]:
    """The decoded start, middle and end of a payload, :data:`_SNIFF_CHARS`
    characters each, or all of it (to its last whole 4-character group) when
    it is short. A loose payload is sampled the same way."""
    if len(payload) <= 3 * _SNIFF_CHARS:
        return [_window(payload, 0, len(payload))]
    middle, end = len(payload) // 2, len(payload) - _SNIFF_CHARS
    return [_window(payload, at, _SNIFF_CHARS) for at in (0, middle, end)]


def _encoding(raw: bytes, charset: str) -> str:
    """The text encoding of ``raw``: from a byte-order mark, else from the NUL
    in every other byte that UTF-16 gives Latin text, else ``charset``, else
    UTF-8."""
    if raw.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    even, odd = raw[:512:2], raw[1:512:2]
    if len(odd) >= 2 and odd.count(0) >= 0.9 * len(odd) > even.count(0):
        return "utf-16-le"
    if len(odd) >= 2 and even.count(0) >= 0.9 * len(even) > odd.count(0):
        return "utf-16-be"
    try:
        return codecs.lookup(charset).name if charset else "utf-8"
    except LookupError:
        return "utf-8"


def _decode(raw: bytes, encoding: str) -> str:
    """``raw`` as text, each invalid byte replaced; UTF-8 when ``encoding`` is
    not a text encoding (``base64``, ``rot13``)."""
    try:
        return raw.decode(encoding, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _text_share(text: str) -> float:
    shown = sum(1 for c in text if (c.isprintable() and c != "\ufffd") or c in "\t\n\r")
    return shown / max(len(text), 1)


def _is_binary_data(samples: list[bytes], encoding: str) -> bool:
    """Whether a payload, given by its :func:`_samples`, is binary data, which
    is not scanned: its first bytes match a known binary format
    (:data:`_SIGNATURES`), and its start, middle and end do not decode mostly
    to text (:data:`_TEXT_SHARE`), in ``encoding`` or in UTF-8.

    Everything else is text, whatever it declares. The signature alone is not
    enough: a PNG signature in front of a ``.env`` file must not hide it. The
    samples catch a text file behind a signature, and a PDF whose first
    objects are text before its compressed streams. They do not catch a value
    placed on purpose in the binary part of a real file.
    """
    if not _has_signature(samples[0]):
        return False
    return all(
        _text_share("".join(_decode(raw, codec) for raw in samples)) < _TEXT_SHARE
        for codec in {encoding, "utf-8"}
    )


def _attachment_texts(blobs: dict[str, tuple[str, str]], max_bytes: int) -> list[str]:
    """The decoded text of each inline payload (``{payload: (media type,
    charset)}``) that is not binary data.

    A payload with a text media type (:func:`_is_text_type`) is always text.
    Any other payload is text unless :func:`_is_binary_data` says it is
    binary: the declared type is the sender's word, and text sent as
    ``input_audio`` or ``image/png`` must not leave unscanned. Text is decoded
    in its :func:`_encoding`, with each invalid byte replaced, so a Latin-1 or
    cp1252 file loses only its non-ASCII characters. When that encoding is not
    UTF-8, the payload is also decoded as UTF-8 and both texts are scanned: a
    wrong ``charset`` label, or a UTF-16 start in front of UTF-8 text, must
    not hide the plain bytes. A loose ``data:`` URL
    payload, or one shorter than :data:`MIN_BINARY_LEN`, that does not decode
    mostly to text is also scanned as written: it may be a token that only
    looks like base64. Text inside a PDF
    or an Office file is not extracted: that would need a parser for each
    format in the gate.

    Raises :class:`SecretScanTooLarge` when the texts of all payloads
    together (each decode, and each payload scanned as written) could be over
    ``max_bytes``, before they are decoded: a text attachment that cannot be
    scanned must not pass.
    """
    texts: list[str] = []
    total = 0

    def count(size: int) -> None:
        nonlocal total
        total += size
        if total > max_bytes:
            log.warning("egress: text attachments over the %d-byte decode limit", max_bytes)
            raise SecretScanTooLarge("too_large_to_scan")

    for payload, (media_type, charset) in blobs.items():
        if not payload.strip(" \t\r\n="):
            continue
        samples = _samples(payload)
        encoding = _encoding(samples[0], charset)
        if not _is_text_type(media_type) and _is_binary_data(samples, encoding):
            continue
        encodings = [encoding] if encoding in ("utf-8", "utf-8-sig") else [encoding, "utf-8"]
        count(len(encodings) * (len(payload) // 4 * 3 + 3))
        raw = _b64decode(payload)
        decoded = [_decode(raw, codec) for codec in encodings]
        texts.extend(decoded)
        if (len(payload) < MIN_BINARY_LEN or not _is_base64(payload)) and all(
            _text_share(text) < _TEXT_SHARE for text in decoded
        ):
            count(len(payload))
            texts.append(payload)
    return texts


class Number:
    """A JSON number other than an integer, kept as its source text.

    ``float`` would round a long number (and so hide digits a scan needs) and
    re-serialise it in another form. :func:`dumps` writes the text back as it
    came.
    """

    __slots__ = ("text",)

    def __init__(self, text: str) -> None:
        self.text = text


class NonFiniteNumber(ValueError):
    """A body holds ``NaN``, ``Infinity``, or a number too large for a float."""


def _parse_number(text: str) -> Number:
    if not math.isfinite(float(text)):
        raise NonFiniteNumber(text)
    return Number(text)


def _parse_constant(text: str) -> Any:
    raise NonFiniteNumber(text)


def loads(body: bytes) -> Any:
    """Parse ``body``, keeping each non-integer number as a :class:`Number`.

    Raises :class:`NonFiniteNumber` for a number that is not finite: a
    provider's parser may reject or change it, and :func:`dumps` cannot write
    it as valid JSON.
    """
    return json.loads(body, parse_float=_parse_number, parse_constant=_parse_constant)


def dumps(data: Any, *, ensure_ascii: bool = True) -> str:
    """``json.dumps`` that writes each :class:`Number` as its source text.

    Each number is first written as a string holding a random marker and its
    index, and the quoted markers are then replaced. The marker is new for
    each call, so a string in the body cannot match it.
    """
    numbers: list[str] = []
    marker = secrets.token_hex(16)

    def number(obj: Any) -> str:
        if not isinstance(obj, Number):
            raise TypeError(f"{type(obj).__name__} is not JSON serializable")
        numbers.append(obj.text)
        return f"{marker}:{len(numbers) - 1}"

    text = json.dumps(data, ensure_ascii=ensure_ascii, default=number)
    if not numbers:
        return text
    return re.sub(f'"{marker}:([0-9]+)"', lambda m: numbers[int(m[1])], text)


def _scan_only_texts(
    data: dict[str, Any], rewritable: set[tuple[int, Any]]
) -> tuple[list[str], dict[str, tuple[str, str]]]:
    """Every distinct string in ``data`` that is not in ``rewritable`` (as
    ``(id(container), key)``) or an inline payload: each dict key, each other
    string value, and the JSON text of each number, in the order first found.
    Also each distinct inline payload (:func:`_inline_payload`), as
    ``{payload: (media type, charset)}``; a text media type wins over
    another one.

    A content part is a dict in the ``content`` or ``output`` list of a
    message or item (a dict in the top-level ``messages`` or ``input`` list),
    or in the ``content`` list of such a part of type ``tool_result``. A dict
    in a ``content`` list anywhere else is not a part, so its strings are
    scanned as they are.

    A key is never rewritten: a schema's property names are listed again in its
    ``required``, and tool input keys are argument names. A number is scanned,
    as written in the body, because a long digit run can be a secret. A
    scan-only string is never changed, so one copy of it is enough to find
    what it holds; schemas repeat their keywords many times. Walks with an
    explicit stack, so deep nesting costs no more than flat data.
    """
    texts: dict[str, None] = {}
    blobs: dict[str, tuple[str, str]] = {}
    messages: set[int] = set()
    parts: set[int] = set()
    # Each entry: a dict or list, the dict that holds it (for a list's items,
    # the list's holder), and the key it sits under there.
    stack: list[tuple[Any, Any, Any]] = [(data, None, None)]
    while stack:
        obj, holder, slot = stack.pop()
        is_dict = isinstance(obj, dict)
        items = obj.items() if is_dict else enumerate(obj)
        for key, value in items:
            if is_dict:
                texts[key] = None
            if isinstance(value, (dict, list)):
                if is_dict:
                    stack.append((value, obj, key))
                else:
                    if isinstance(value, dict):
                        if holder is data and slot in ("messages", "input"):
                            messages.add(id(value))
                        elif slot in _PART_LISTS and (
                            id(holder) in messages
                            or (id(holder) in parts and holder.get("type") == "tool_result")
                        ):
                            parts.add(id(value))
                    stack.append((value, holder, slot))
            elif isinstance(value, Number):
                texts[value.text] = None
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                texts[json.dumps(value)] = None
            elif not isinstance(value, str) or (id(obj), key) in rewritable:
                continue
            elif (
                not is_dict
                or (found := _inline_payload(obj, key, holder, slot, value, parts)) is None
            ):
                texts[value] = None
            elif not _is_text_type(blobs.get(found[0], ("", ""))[0]):
                blobs[found[0]] = found[1:]
    return list(texts), blobs


def _scan_only_spans(texts: list[str]) -> list[list[Span]]:
    """corpus-detect's spans for each of ``texts``, each found in its own text.

    A match must not reach across two strings (a phone word in one key and a
    number in the next), so each string counts alone. One call per string is
    slow for a large schema, so a group of :data:`_DETECT_GROUP` strings is
    first checked joined with :data:`SEPARATOR`, and only a group with a finding
    is checked again string by string. Joining cannot hide a match: the
    separator is a token boundary for every detector, and a match that a
    longer one in the joined text takes over still marks the group.
    """
    per_text: list[list[Span]] = [[] for _ in texts]
    for lo in range(0, len(texts), _DETECT_GROUP):
        group = texts[lo : lo + _DETECT_GROUP]
        if detect_spans(SEPARATOR.join(group)):
            for i, text in enumerate(group, lo):
                per_text[i] = detect_spans(text)
    return per_text


def scan_texts(scanner: SecretScanner | None, texts: list[str]) -> list[list[Span]]:
    """The scanner's secret spans for each of ``texts``; see :func:`scan_body`."""
    return scan_body(scanner, texts)[0]


def _every_copy(texts: list[str], values: dict[str, str]) -> list[list[Span]]:
    """A span over every occurrence of each value (``{value: type}``) in each text."""
    per_text: list[list[Span]] = [[] for _ in texts]
    for value, entity_type in values.items():
        for i, text in enumerate(texts):
            at = text.find(value)
            while at >= 0:
                per_text[i].append(Span(at, at + len(value), entity_type, "secret"))
                at = text.find(value, at + len(value))
    return per_text


def _fold(text: str) -> str:
    """``text`` in one Unicode normalization and case, to compare changed copies."""
    return unicodedata.normalize("NFKC", text).casefold()


def _strings(obj: Any) -> Iterator[str]:
    """Every string in a parsed JSON value, dict keys included.

    Walks with an explicit stack, so deep nesting costs no more than flat data.
    """
    stack = [obj]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            for key, value in item.items():
                yield key
                stack.append(value)
        elif isinstance(item, list):
            stack.extend(item)


def _base64_forms(raw: bytes) -> set[str]:
    """The base64 text of ``raw`` at each of the three byte alignments.

    A value inside a larger encoded blob (``user:password`` in a Basic-auth or
    Docker config) starts 0, 1 or 2 bytes into a 3-byte group. For each
    alignment, keep only the characters that depend on ``raw`` alone: drop the
    leading ones that carry prefix bits and the last one when it carries
    padding bits.
    """
    forms: set[str] = set()
    for k in range(3):
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            text = encode(b"\0" * k + raw).decode().rstrip("=")
            end = len(text) - (1 if (k + len(raw)) % 3 else 0)
            forms.add(text[-(-8 * k // 6) : end])
    return forms


def residual_values(data: dict[str, Any], values: frozenset[str]) -> bool:
    """Whether a copy of any of ``values`` is still in the parsed body ``data``.

    The texts searched are every string and the serialized body (numbers and
    keys too). Each text is also searched URL-decoded and HTML-unescaped (in
    both orders), and all are compared in :func:`_fold` form. In them, the
    check looks for the value as written, JSON-escaped (with and without ASCII
    escapes), and in hex. It also looks for the value's standard and URL-safe
    base64 at every alignment (:func:`_base64_forms`) in each text with its
    white space removed, so a wrapped blob is found.

    Not found: base64 of another text encoding (UTF-16, Latin-1) or of a
    changed value, base64 nested twice, base32, other hex formats, shell
    quoting, and a reversed or rotated value.
    """
    if not values:
        return False
    plain = [*_strings(data), dumps(data, ensure_ascii=False), dumps(data)]
    decoded = {
        form
        for text in plain
        for form in (
            text,
            unquote(text),
            html.unescape(text),
            html.unescape(unquote(text)),
            unquote(html.unescape(text)),
        )
    }
    folded = [_fold(text) for text in decoded]
    unwrapped = ["".join(text.split()) for text in plain]
    for value in values:
        raw = value.encode()
        encoded = _base64_forms(raw)
        changed = {
            _fold(form)
            for form in (
                value,
                json.dumps(value)[1:-1],
                json.dumps(value, ensure_ascii=False)[1:-1],
                raw.hex(),
            )
        }
        if any(form in text for text in unwrapped for form in encoded):
            return True
        if any(form in text for text in folded for form in changed):
            return True
    return False


def scan_body(
    scanner: SecretScanner | None,
    texts: list[str],
    redact_only_types: frozenset[str] = frozenset(),
) -> tuple[list[list[Span]], frozenset[str], dict[str, int]]:
    """The scanner's secret spans for each of ``texts``, from one scanner call;
    the captured redact-only values; and the refusal counts for redact-only
    findings that cannot be masked.

    A finding of a type in ``redact_only_types`` also masks every copy of its
    captured value in every text, since only the span the rule matched is
    reported and the request is not refused. A finding whose value is unknown
    (an older sidecar, or a value decoded from an encoding) or holds white space
    counts as :data:`UNLOCATED`, and one whose value is shorter than
    :data:`MIN_REDACT_LEN` counts as :data:`SHORT`, for the caller to refuse.
    More than :data:`MAX_REDACT_VALUES` distinct values count as
    :data:`TOO_MANY`; the values are then not returned.

    The texts are joined with :data:`SEPARATOR` and scanned once, and each span
    is mapped back to offsets in the texts it covers. A span reaching across a
    separator is clipped to each text it touches (masking a little more, never
    less), and a part of it lying only on the separator is dropped. No call is
    made without a scanner or without any text.
    """
    per_text: list[list[Span]] = [[] for _ in texts]
    if scanner is None or not any(texts):
        return per_text, frozenset(), {}
    starts: list[int] = []
    offset = 0
    for text in texts:
        starts.append(offset)
        offset += len(text) + len(SEPARATOR)
    joined = SEPARATOR.join(texts)
    values: dict[str, str] = {}
    refused: dict[str, int] = {}
    for span in scanner.spans(joined):
        if span.entity_type in redact_only_types:
            value = (
                joined[span.secret_start : span.secret_end]
                if isinstance(span, SecretSpan) and span.has_secret
                else ""
            )
            if not value or any(c.isspace() for c in value):
                refused[UNLOCATED] = refused.get(UNLOCATED, 0) + 1
            elif len(value) < MIN_REDACT_LEN:
                refused[SHORT] = refused.get(SHORT, 0) + 1
            else:
                values[value] = span.entity_type
        i = bisect_right(starts, span.start) - 1
        while i < len(texts) and starts[i] < span.end:
            lo = max(span.start, starts[i]) - starts[i]
            hi = min(span.end, starts[i] + len(texts[i])) - starts[i]
            if lo < hi:
                per_text[i].append(Span(lo, hi, span.entity_type, span.category))
            i += 1
    if len(values) > MAX_REDACT_VALUES:
        refused[TOO_MANY] = 1
        values = {}
    for spans, copies in zip(per_text, _every_copy(texts, values), strict=True):
        spans.extend(copies)
    return per_text, frozenset(values), refused


def redact_payload(
    data: dict[str, Any],
    scanner: SecretScanner | None,
    redact_only_types: frozenset[str] = frozenset(),
    blocks: Callable[[str], bool] | None = None,
    decode_max_bytes: int = DECODE_MAX_BYTES,
) -> dict[str, int]:
    """Scan every string of a model request body, and redact its free text in place.

    The free text (:func:`_text_slots`) covers the OpenAI and Anthropic shapes
    that carry user text:

    - chat: each message's ``content`` (a string or content parts, including an
      Anthropic ``tool_result`` part's nested ``content`` and a ``tool_use``
      part's ``input`` values) and each assistant
      ``tool_calls[].function.arguments``;
    - each message's ``reasoning_content``, ``reasoning`` and ``refusal``, and a
      Responses ``reasoning`` item's ``summary`` text;
    - Anthropic's top-level ``system`` and Responses ``instructions``;
    - embeddings, TTS and Responses ``input`` (a string, a list of strings, or
      items, including ``function_call`` ``arguments`` and
      ``function_call_output`` ``output``) and legacy completions ``prompt``;
    - each tool's ``description``.

    Every other string, every dict key and every number is scan-only
    (:func:`_scan_only_texts`): it is not changed. A finding in it of a type in
    ``redact_only_types``, or one that ``blocks`` (default: every type), is
    counted and adds :data:`SCAN_ONLY`; any other finding there is left out.
    An inline payload (:func:`_inline_payload`) is not scanned as a string.
    When it is text, its decoded text (:func:`_attachment_texts`, at most
    ``decode_max_bytes``) is scanned like a scan-only string, but a finding
    there adds :data:`ATTACHMENT`.

    Each free text is redacted by corpus-detect together with the ``scanner``'s
    spans for it. The scan-only strings go in the same scanner call, after the
    free text; corpus-detect checks each of them on its own
    (:func:`_scan_only_spans`). Returns a value-free ``{type: count}`` tally of
    ``RedactResult.counts`` (each matched span counted once), plus every
    sidecar span type those counts leave out, plus the counted scan-only
    findings, plus the refusal counts of :func:`scan_body`, plus
    :data:`RESIDUAL` when a redact-only value is still in ``data`` after
    redaction.
    """
    slots = _text_slots(data)
    texts = [container[key] for container, key in slots]
    fixed, blobs = _scan_only_texts(data, {(id(container), key) for container, key in slots})
    attached = _attachment_texts(blobs, decode_max_bytes)
    per_text, values, counts = scan_body(scanner, texts + fixed + attached, redact_only_types)
    for (container, key), text, extra in zip(slots, texts, per_text[: len(texts)], strict=True):
        result = redact(text, extra_spans=extra)
        container[key] = result.text
        for entity_type, n in result.counts.items():
            counts[entity_type] = counts.get(entity_type, 0) + n
        # A sidecar span wholly covered by a detected one (the same token found
        # by both) is masked under the other's type, so ``redact`` does not count
        # it. Count it anyway: a block on the sidecar's types must not be
        # sidestepped by a coincident corpus-detect match.
        for span in extra:
            if span.entity_type not in result.counts:
                counts[span.entity_type] = counts.get(span.entity_type, 0) + 1
    split = len(texts) + len(fixed)
    for key, sidecar, strings in (
        (SCAN_ONLY, per_text[len(texts) : split], fixed),
        (ATTACHMENT, per_text[split:], attached),
    ):
        for spans in (*sidecar, *_scan_only_spans(strings)):
            for span in spans:
                t = span.entity_type
                if t in redact_only_types or blocks is None or blocks(t):
                    counts[t] = counts.get(t, 0) + 1
                    counts[key] = 1
    if residual_values(data, values):
        counts[RESIDUAL] = 1
    return counts


def _unparseable(policy: EgressPolicy, reason: str, *, complete: bool) -> Verdict:
    if not complete:
        log.warning("egress: refusing an uninspectable partial body (%s)", reason)
        return refusal(403, "egress_policy", "request body was not buffered", "unbuffered")
    if policy.pass_unparseable:
        # Routine for multipart audio uploads, so not a warning.
        log.info("egress: passing an uninspectable body through (%s)", reason)
        return PASS
    log.warning("egress: refusing an uninspectable body (%s)", reason)
    return refusal(403, "egress_policy", "request body could not be inspected", "unredactable")


def inspect(
    body: bytes,
    client_id: str | None = None,
    *,
    policy: EgressPolicy,
    scanner: SecretScanner | None,
    complete: bool = True,
) -> Verdict:
    """Decide what may leave for one request body; see the module docstring.

    ``scanner`` is the secret-scan sidecar client, or ``None`` when it is
    disabled; any error it raises propagates, for the adapter to refuse.
    ``complete`` is false when ``body`` may be only part of the request body. A
    parseable part is still scanned as a whole body; only the unparseable path
    differs, refusing it whatever ``pass_unparseable`` says.
    """
    if not body:
        return PASS
    try:
        data = loads(body)
    except NonFiniteNumber:
        # JSON a provider would parse, so it must not take the unparseable
        # path, which PASS_UNPARSEABLE lets through unscanned.
        log.warning("egress: refusing a body with a non-finite number")
        return refusal(
            403, "egress_policy", "request body has a non-finite number", "non_finite_number"
        )
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return _unparseable(policy, str(exc), complete=complete)
    if not isinstance(data, dict):
        return _unparseable(policy, "request body is not a JSON object", complete=complete)

    model = data.get("model")
    if isinstance(model, str) and model in policy.skip_models:
        return PASS

    if client_id in policy.batch_clients and len(body) > policy.batch_max_bytes:
        log.warning("egress: refusing %d-byte body from batch client %s", len(body), client_id)
        return refusal(
            413,
            "request_too_large",
            f"request body exceeds the batch-client limit of {policy.batch_max_bytes} bytes; "
            "cap the input before sending",
            f"batch body {len(body)} bytes",
        )

    try:
        counts = redact_payload(
            data, scanner, policy.redact_only_types, policy.blocks, policy.decode_max_bytes
        )
    except SecretScanTooLarge:
        log.warning("egress: refusing a body whose text is too large to scan")
        return refusal(
            413,
            "request_too_large",
            "request text is too large to scan for secrets",
            "too_large_to_scan",
        )
    blocked = {
        t
        for t in counts
        if t in (UNLOCATED, SHORT, RESIDUAL, TOO_MANY, SCAN_ONLY, ATTACHMENT) or policy.blocks(t)
    }
    if blocked:
        log.warning("egress: refusing request body; types=%s", sorted(blocked))
        return refusal(
            403,
            "egress_policy",
            "request blocked by egress data policy",
            "blocked " + json.dumps(counts, sort_keys=True),
        )
    if not counts:
        return PASS
    log.info("egress: redacted request body; findings=%s", counts)
    return Verdict("replace", body=dumps(data).encode(), detail=json.dumps(counts))
