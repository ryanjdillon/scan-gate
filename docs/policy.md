# The egress policy

`scan_gate.egress.policy` decides what may leave the network in an LLM request
body. It is gateway-neutral: it takes a body (and the calling client's id, when
the gateway forwards one) and returns a verdict — pass, replace with a redacted
body, or refuse with a status code. A protocol adapter (today only
[Envoy ext_proc](envoy.md)) maps the verdict onto its gateway's wire format.
Only detection types and counts are logged, never a matched value or a body.

## Order

For each body, in order: a body that is not a JSON object is refused (or passed,
when `CORPUS_SCAN_GATE_PASS_UNPARSEABLE` is set and the body is complete; an
incomplete one, a chunk of a larger body, is always refused with `unbuffered`;
a body with a non-finite number, `NaN`, `Infinity` or a number too large for
a float, is always refused with `non_finite_number`); a model in `CORPUS_SCAN_GATE_SKIP_MODELS` passes unscanned; a batch client's
oversized body gets a 413; otherwise every string in the body is scanned by
corpus-detect and the [secretscan sidecar](#the-secret-scan-sidecar) (see
[What is scanned](#what-is-scanned)), free text is redacted, and a finding in
`CORPUS_SCAN_GATE_BLOCK_TYPES` gets a 403, as does a redact-only finding in a
scan-only string or in a [text attachment](#inline-text-attachments). A body
whose text is too large for the sidecar, or whose text attachments are too
large to decode, gets a 413 (`too_large_to_scan`). An error inside the policy is
always refused (`scan_error`), never passed and never left to the proxy, whatever
the settings, and so is any sidecar failure. Refusals carry an OpenAI-style JSON error.
`SKIP_MODELS` takes exact names, not patterns, so a typo can only make the gate
scan more. Skipping trusts the body's `model` field, so it is sound only where the
gateway routes on that same field: a request naming a local model must not be
able to reach a cloud backend. Do not list a model if any route sends that name
off the network, and keep path-routed cloud endpoints off the skip path.

The client id is the caller's `x-client-id` request header, which the
gateway sets after authenticating the API key.

## What is scanned

The gate scans every string in the body, every dict key and every number. It
does not keep a list of fields to scan, so a field it does not know is scanned
too. Fail closed is the goal for secrets: a refusal of a clean request is a
cost, a secret sent to a provider is a leak. Each value is one of three kinds.

**Free text** is scanned and redacted in place:

- chat `messages[].content`: a string, or the parts' `text`, a `refusal`
  part's `refusal`, an Anthropic `tool_result` part's nested `content`, and
  the values of a `tool_use` part's `input`;
- chat `messages[].tool_calls[].function.arguments`;
- replayed reasoning: `messages[].reasoning_content`, `messages[].reasoning`
  (a string) and `messages[].refusal`;
- Anthropic `system` and Responses `instructions`;
- embeddings, TTS and Responses `input`, and completions `prompt`: a string, a
  list of strings, or items. In Responses items this covers message
  `content`, `function_call` `arguments`, `function_call_output` `output` and
  a `reasoning` item's `summary[].text`;
- `tools[].description` (Anthropic and Responses) and
  `tools[].function.description` (OpenAI chat).

**Scan-only strings** are all other strings, every dict key, and the JSON text
of every number: `model`, `role`, `type`, ids, a message `name`, `user`, tool
names, tool input schemas (`tools[].function.parameters`,
`tools[].input_schema`), `response_format`, `metadata`, Anthropic `thinking`
blocks, and any field the gate does not know. A rewrite of one of them can
break the request: a JSON-schema keyword, an enum value, a property name that
`required` lists again, an id that a later message refers to, or a `thinking`
block that its `signature` covers. So the gate never changes them. A finding in
one refuses the request (403, count key `scan_only`) only when:

- its type is in `CORPUS_SCAN_GATE_BLOCK_TYPES` (a secret, under the
  defaults); or
- its type is in `CORPUS_SCAN_GATE_REDACT_ONLY_TYPES`, because it cannot be
  masked in place.

A finding of any other type there (an email, a phone number, an IBAN, a
national id) is not counted, and the request goes on with it. So an email in
a schema example passes, and the same email in the tool's description is
redacted. Dict keys are scanned because they carry text too (`metadata` keys,
tool argument names), and they are never rewritten. Numbers are scanned
because a long digit run can be a secret. Each number is kept as written in
the body, so the scan sees every digit, and a redacted body writes it back
unchanged (`0.70` stays `0.70`). Each distinct scan-only string is
scanned once, as it cannot change.

**Inline payloads** are not scanned as strings. Base64 image, audio and file
data would only fill the sidecar's size limit and match high-entropy rules.
Unless the payload is binary data, its decoded text is scanned instead; see
[Inline text attachments](#inline-text-attachments). Only these content-part
shapes hold a payload, and only in a real content part. A content part is a
dict in the `content` list (or a Responses `function_call_output` `output`
list) of a message or item, that is a dict in the top-level `messages` or
`input` list, or in the `content` list of such a part of type `tool_result`.
Its `type` must name the shape. A `content` list anywhere else (under
`metadata`) holds no parts. A value holds a payload only when it is a `data:`
URL with a base64 payload or, where noted, bare standard base64 of at least 256
characters:

- OpenAI chat `image_url` part's `image_url.url` and Responses `input_image`
  part's `image_url`: a `data:` URL;
- OpenAI chat `file` part's `file.file_data` and Responses `input_file` part's
  `file_data`: also bare base64;
- OpenAI `input_audio` part's `input_audio.data`: bare base64;
- Anthropic `image` and `document` part's `source.data`, when `source.type` is
  `base64`: bare base64, with the media type in `source.media_type`.

A `data:` URL payload may use standard or URL-safe base64, with or without
padding, and with white space or line breaks. Bare base64 must be standard
and padded. Any other value under these keys is scanned like any other
string: an `https` image URL, a text document source, a short bare value such
as a raw access key, or the same key outside its content part
(`metadata.image_url`). Binary data in any other shape is scanned too: a
large blob then gets a 413, never a pass.

Gemini `inline_data` (`contents[].parts[].inline_data.data`) is not a known
shape: it is scanned as a string, and a large one gets a 413. This is a
known gap.

### Inline text attachments

A text file sent as a base64 payload (a `.env` file as `file_data`, a
`data:text/plain;base64,…` URL, an Anthropic `document` with
`media_type: text/plain`) is decoded, and its text is scanned in the same
sidecar call and by corpus-detect.

**Binary data.** A payload is skipped as binary data only when both are true:

- its first bytes match a known binary format: PNG, JPEG, GIF, WebP and WAV
  (`RIFF`), BMP, TIFF, OGG, FLAC, MP3 (an ID3 tag or a frame header), AAC,
  ISO media (`ftyp`: MP4, MOV, HEIC, AVIF), WebM and Matroska, PDF, ZIP
  (with `.docx` and `.xlsx`), old Office files, gzip and 7z
  (`_SIGNATURES` in `policy.py`); and
- its start, middle and end (4096 base64 characters each, or all of a short
  payload) do not decode mostly to text, in the encoding below or in UTF-8:
  less than 80 % of the characters are printable or white space. Compressed
  image and audio data reaches about 40 %. A loose `data:` URL payload is
  sampled the same way, with white space removed from each window.

The media type that the request declares does not decide this. It is the
sender's word, so text sent as `input_audio` or as `image/png` is scanned. A
signature alone is not enough either: a PNG signature in front of a `.env`
file does not hide it, and a PDF whose start is text is skipped only when its
middle and end are binary. Every other payload is decoded as text. The cost
for an image is three decodes of 4096 characters.

**Text encoding.** A payload is decoded with each invalid byte replaced, in:

1. UTF-8 or UTF-16, when it starts with a byte-order mark;
2. UTF-16 LE or BE, when its first 512 bytes have a NUL in every other byte
   (Latin text in UTF-16);
3. the `charset` of a `data:` URL (`data:text/plain;charset=utf-16le;base64,…`),
   when Python knows it as a text encoding;
4. else UTF-8. A Latin-1 or cp1252 file loses only its non-ASCII characters.

When the encoding is not UTF-8, the payload is also decoded as UTF-8, and
both texts are scanned. So a wrong `charset` label (ASCII labelled `utf-16`,
`utf-32`, `cp037` or `utf-7`), or a UTF-16 start in front of UTF-8 text,
does not hide the plain bytes. Both texts count towards the size limit.

A `data:` URL payload that is loose (URL-safe, unpadded or wrapped) or shorter
than 256 characters, and that does not decode mostly to text, is also scanned
as written: it may be a token that only looks like base64.

**Findings.** The gate does not change an attachment. Masking a value would
change the file's bytes and length without the sender seeing it, so a finding
there is treated as in a scan-only string: a blocked or redact-only finding
refuses the request (403, count key `attachment`), and any other finding (an
email in a CSV) passes. A redact-only type is therefore refused in an
attachment, not masked.

**Size.** The decoded text of all text attachments in one body may be at most
`CORPUS_SCAN_GATE_SECRETSCAN_MAX_BYTES` (the sidecar's size limit, which this
text counts towards). Each decode counts, and so does a payload scanned as
written. A body over it is refused (413, `too_large_to_scan`) before any of
it is decoded. Only text counts: a large image does not. A binary format with
no signature in the list (AIFF, ICO) is decoded as text, so a large one gets
a 413. The
limit and the decode also apply when the sidecar is disabled, because
corpus-detect still scans the text: a private key in a text attachment is
found without the sidecar.

**Not found:** a value in the parts of a real image or other binary file that
the samples do not cover, base64 nested twice, a compressed file (gzip), a
pattern made to be just under 80 % printable, an encoding other than the
ones above (UTF-32 without a `charset`), and the text inside a PDF or an
Office file. UTF-32 LE text with a byte-order mark starts with `FF FE 00 00`,
which matches the MP3 frame signature, and decodes as UTF-16 to less than
80 % printable, so it is skipped. Extracting that text would need a parser for each
format inside the gate, with its own cost and attack surface. Keep such files
off a route where a secret in them must not leave.

The scan-only strings go to the sidecar in the same call as the free text, so
a body still costs one sidecar call, and the size limit counts them. The
separator ends a token for every sidecar rule. corpus-detect checks each
scan-only string on its own, so no match reaches across two strings (a phone
word in one key and a number in the next). For speed it first checks a group
of 64 strings joined, and checks each string of a group on its own only when
the group has a finding.

## What is redacted

Each match is replaced by a `[REDACTED:<type>]` placeholder by the
[corpus-detect detectors](https://github.com/ryanjdillon/corpus/blob/main/docs/detect.md):

[detectors](https://github.com/ryanjdillon/corpus/blob/main/docs/detect.md):

- credentials (`leaks`): private keys, API keys and tokens; a private key is
  blocked by default (`BLOCK_TYPES`) rather than redacted;
- identity and financial numbers (`pii`): IBANs and crypto wallets on format,
  and US SSNs, credit cards and US bank numbers only with a context word right
  beside them, so an order number that looks like a card passes. The context
  words are Presidio's English ones plus Norwegian ones for a card (`kort`,
  `kortnummer`…) and an account (`konto`, `kontonummer`…); see
  [Tiers](https://github.com/ryanjdillon/corpus/blob/main/docs/tiers.md#what-financial_id-does-not-find) for what still passes;
- Norwegian national id numbers (fødselsnummer, D-nummer, H-nummer, and the tax
  administration's Tenor synthetic test numbers), only when both mod-11 check
  digits and the birth date are valid;
- Norwegian bank account numbers, only when the mod-11 check digit is valid:
  dotted (`NNNN.NN.NNNNN`) or spaced (`NNNN NN NNNNN`, no-break spaces too) on
  format, and a bare 11-digit run only with an account word beside it (`konto`,
  `kontonummer`, `kontonr`, `account`, `bank`…). A bare run that is also a valid national id
  is reported as a national id;
- email addresses;
- phone numbers, only when they are clearly phones: an international prefix
  (`+47`, or `0047` followed by a separator), or a phone word within 32
  characters before the number (`tlf`, `telefon`, `mobil`, `mob`, `phone`, `tel`,
  `cell`, `direkte`, `fax`, including compounds such as `telefonnummer`, and
  allowing a bracket or one short word in between, as in `Tlf (privat)` or
  `Phone number:`). A bare digit run passes, because order numbers, references,
  dates and amounts look the same and redacting them would degrade what the
  model reads. The redaction ends once the number holds 8 digits after any
  country code, so a date or org number that follows stays readable.

Email addresses and phone numbers are redacted on egress only. They are too
common in mail to count as findings in the archive audit; the national id
and bank account numbers are counted there too.

## The secret-scan sidecar

Alongside corpus-detect, every scanned body's text goes to the
[secretscan sidecar](../sidecar/secretscan/README.md), which runs Betterleaks'
ruleset and returns code point spans and rule ids, never a value. Each finding
becomes a span of type `secret:betterleaks:<rule id>` (`.` replaced by `_`,
e.g. `secret:betterleaks:auth0-client-secret_1`), checked with corpus-detect's
`validate_spans`, and each text is redacted with
`redact(text, extra_spans=…)`. Where a sidecar span overlaps a corpus-detect
one, every character either covers is masked, and a secret wins over pii.

**One call per request.** The texts of a body (every string listed in
[What is scanned](#what-is-scanned)) are
joined with a blank line (`\n\n`) and scanned in one call; each span is then
mapped back to offsets in the field it came from. A newline ends a token for
every Betterleaks rule, so a secret inside one field is found as it would be
alone. A span reaching across a separator, which a rule matching `key: value`
over a line break could produce, is clipped to each field it touches, masking
a little more rather than less, and counts once in each; a part lying only on
the separator is dropped.

**Blocking.** The default `BLOCK_TYPES` includes `secret:betterleaks:*`, so a
request carrying any secret Betterleaks finds is refused (403), not merely
masked. Blocking reads corpus-detect's per-span `counts`, plus every sidecar
span type those leave out: when both detectors find the same token, it is
masked under corpus-detect's type (`github_token`) but still counted under the
Betterleaks one, so the block holds. A type in `REDACT_ONLY_TYPES` is the
exception: every copy of its captured value is masked and the request goes
on, unless another finding in the same request is blocked, or the value is
unknown, short, or still in the body after redaction. See [block types](configuration.md#block-types)
and [redact-only types](configuration.md#redact-only-types).

**Fail closed.** Anything short of a well-formed 200 from the sidecar is an
error, and the adapter refuses it (`scan_error`). See
[the sidecar settings](configuration.md#the-secretscan-sidecar) for the timeout
budget and size limit. Logs carry types and counts, and the sidecar's status
code on a failure, never text.
