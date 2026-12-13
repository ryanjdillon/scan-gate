# scan-gate

A fail-closed egress redactor for LLM request bodies. An AI gateway sends every
request bound for a model provider through scan-gate first; scan-gate redacts
PII and credentials, refuses what must never leave (a private key, any secret
Betterleaks finds, an oversized batch body), and passes requests for locally
served models unscanned. It logs
detection types and counts, never a matched value or a body.

It speaks Envoy's External Processing (`ext_proc`) gRPC protocol, so any
Envoy-based gateway can call it. The detectors are
[corpus-detect](https://github.com/ryanjdillon/corpus/tree/main/packages/detect)'s
PII recognisers and credential rules, in process, plus
[Betterleaks](https://github.com/betterleaks/betterleaks)' ruleset in the
[secretscan sidecar](#secret-scan-sidecar).

## Deployment

The image is `ghcr.io/ryanjdillon/scan-gate:<tag>`, built by
`.github/workflows/docker.yml` on each `v*` tag. Its entrypoint is `scan-gate`,
which takes no arguments, so a pod runs it with no `command` and no `args`.
It is stateless: it needs no database or provider key, only the secretscan
sidecar's socket and the variables below.

```sh
docker run --rm -p 9002:9002 -v secretscan:/run/secretscan \
  ghcr.io/ryanjdillon/scan-gate:v0.6.0
```

With no sidecar on that socket every scanned request is refused; for a local
trial without it, set `CORPUS_SCAN_GATE_SECRETSCAN_ENABLED=false`.

Configure the gateway's ext_proc filter to send request headers and the request
body in `Buffered` mode (request trailers are supported). An unparseable body
that is not the final chunk is always refused (`unbuffered`); see
[the Envoy adapter](docs/envoy.md). Readiness is a
TCP probe on the gRPC port: allow the detectors' cold start (Presidio loads in
seconds).

## Secret-scan sidecar

`ghcr.io/ryanjdillon/scan-gate-secretscan:<tag>`, built from the same tag, is a
Go sidecar that runs Betterleaks' ruleset as a library and returns secret spans
over a Unix socket in the pod. See [sidecar/secretscan](sidecar/secretscan/README.md).

scan-gate needs it: run it in the same pod, sharing an `emptyDir` mounted at
`/run/secretscan` in both containers. Every string of a scanned body goes to
it in one call, and **any sidecar failure refuses the request** (403 `scan_error`):
unreachable, a timeout, any non-200, a malformed reply. A body whose text is
over the sidecar's size limit is refused (413 `too_large_to_scan`) without
being sent. A Betterleaks finding refuses the request (403) under the default
`BLOCK_TYPES`. See [the policy](docs/policy.md#the-secret-scan-sidecar).

## What is scanned

The gate scans every string, dict key and number in the body, so a field it
does not know is scanned too. It redacts free text: message content, replayed
reasoning, `system`, `instructions`, `input`, `prompt`, tool-call arguments and
outputs, and tool descriptions. It never changes any other value (ids, names,
`model`, tool input schemas, `thinking` blocks, keys). A blocked or redact-only
finding there refuses the request (403); any other finding there passes.
Inline base64 data in the known content parts is not scanned as a string. A
text attachment there (a `.env` or JSON file) is decoded and its text scanned;
a blocked or redact-only finding in it refuses the request. Image, audio, PDF
and Office data is skipped. See [what is scanned](docs/policy.md#what-is-scanned).

## Environment

| Variable | Default |
|---|---|
| `CORPUS_SCAN_GATE_ADAPTER` | `envoy-ext-proc` |
| `CORPUS_HOST` | `0.0.0.0` |
| `CORPUS_SCAN_GATE_PORT` | `9002` |
| `CORPUS_SCAN_GATE_WORKERS` | `8` |
| `CORPUS_SCAN_GATE_PASS_UNPARSEABLE` | `false` |
| `CORPUS_SCAN_GATE_FAIL_OPEN` | deprecated alias of `PASS_UNPARSEABLE` |
| `CORPUS_SCAN_GATE_BLOCK_TYPES` | `private_key,secret:betterleaks:*` |
| `CORPUS_SCAN_GATE_REDACT_ONLY_TYPES` | none |
| `CORPUS_SCAN_GATE_SKIP_MODELS` | none |
| `CORPUS_SCAN_GATE_BATCH_CLIENTS` | none |
| `CORPUS_SCAN_GATE_BATCH_MAX_BYTES` | `65536` |
| `CORPUS_SCAN_GATE_GRPC_MAX_MESSAGE_BYTES` | 50 MiB |
| `CORPUS_SCAN_GATE_SECRETSCAN_ENABLED` | `true` |
| `CORPUS_SCAN_GATE_SECRETSCAN_SOCKET` | `/run/secretscan/sock` |
| `CORPUS_SCAN_GATE_SECRETSCAN_TIMEOUT` | `5` (seconds, for the whole call) |
| `CORPUS_SCAN_GATE_SECRETSCAN_MAX_BYTES` | 8 MiB |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset: no telemetry |
| `OTEL_SERVICE_NAME` | `corpus-scan-gate` |

Booleans accept `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off` (and
`t`/`f`, `y`/`n`), in any case; any other value fails at startup. A detector
or sidecar error always refuses the request; no setting passes it.

The names keep the `CORPUS_` prefix from when the gate shipped in the corpus
image. What each does: [Configuration](docs/configuration.md); what happens to a
body: [The egress policy](docs/policy.md).

## Development

```sh
nix develop
just setup   # uv venv + editable install with test and dev extras
just check   # lint, tests, coverage ratchet, commit lint: run before every PR
```

## License

[MPL-2.0](LICENSE).
