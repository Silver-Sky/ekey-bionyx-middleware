# ekey-bionyx-middleware

Small Python service that receives webhook notifications from an [ekey bionyx](https://www.ekey.net/) fingerprint reader and forwards them to any HTTP endpoint of your choice (home automation system, hub, message broker, etc.).

Optionally pairs each webhook with a separate per-finger HTTP action POST so the upstream system also learns *which function* was triggered, not just *who* scanned and *which finger*.

## How it works

```
                ┌───────────────────────────────┐
ekey bionyx ──▶ │  ekey-bionyx-middleware       │ ──▶ Your HTTP endpoint
  webhook       │  (optionally pairs with       │     (POST, JSON or text,
  + per-finger  │   the per-finger action POST) │      Basic auth optional)
  HTTP action   └───────────────────────────────┘
```

1. ekey bionyx fires its webhook on every scan (`POST <WEBHOOK_PATH>`, JSON body).
2. ekey can also be configured per-finger to fire an additional HTTP request — point that at `POST <ACTION_PATH><function-name>` on the middleware. The function name is just whatever slug you choose (`garage`, `front-door`, `gate`).
3. The middleware extracts `userId`, `fingerIndex`, `acqDevId`, and the access result from the webhook JSON, optionally pairs it with the action that arrived in the same scan, adds a timestamp, and POSTs the combined event upstream.

If pairing is disabled (default), the webhook is forwarded immediately and action POSTs are ignored.

## Endpoints exposed by the middleware

| Method | Path | Body | Notes |
|--------|------|------|-------|
| `POST` | `<WEBHOOK_PATH>...` | ekey bionyx JSON | Prefix-match — `/<WEBHOOK_PATH>/<anything>` is accepted, so device-name suffixes are OK. |
| `POST` | `<ACTION_PATH><function>` | (empty body OK) | `<function>` is `[A-Za-z0-9_-]+`. |
| `GET`  | any | — | Health check, returns `200 ekey-bionyx-middleware running`. |

Defaults: `WEBHOOK_PATH=/hook_ekey/`, `ACTION_PATH=/action/`.

## Forwarded payload

`FORWARD_FORMAT=json` (default):

```json
{
  "userId": "UserID",
  "result": "grant",
  "fingerIndex": 1,
  "deviceId": "3300400955634018",
  "function": "garage",
  "timestamp": "2026-05-12T11:28:39"
}
```
-> Right hand 1 Thumb, 2 Index, 3 Middle, 4 Ring, 5 Little | Left (negative)

`FORWARD_FORMAT=text` (semicolon-delimited, convenient for systems that parse URL-encoded virtual inputs):

```
userID;grant;1;3300400955634018;garage;2026-05-12T11:28:39
```

`function` is empty when pairing is disabled or no action arrived within the pairing window.

## Configuration

Copy `.env.example` to `.env` and edit. All settings are env vars; they can also be exported in the shell.

| Variable | Default | Description |
|----------|---------|-------------|
| `LISTEN_HOST` | `0.0.0.0` | Listener bind address |
| `LISTEN_PORT` | `8081` | Listener port |
| `WEBHOOK_PATH` | `/hook_ekey/` | URL prefix for the ekey webhook |
| `ACTION_PATH` | `/action/` | URL prefix for per-finger actions |
| `ACTION_PAIR_WINDOW_S` | `0` | Seconds to wait for the partner half of a (webhook, action) pair. `0` disables pairing. |
| `ALLOWED_IPS` | (empty) | Comma-separated client IP allowlist. Empty = allow all. |
| `TLS_ENABLED` | `false` | Serve over HTTPS. A self-signed cert is auto-generated at `SSL_CERT`/`SSL_KEY` if missing. |
| `SSL_CERT` | — | Path to TLS cert (required when `TLS_ENABLED=true`) |
| `SSL_KEY` | — | Path to TLS private key (required when `TLS_ENABLED=true`) |
| `FORWARD_URL` | — | Full URL of the upstream endpoint (required) |
| `FORWARD_USER` | (empty) | HTTP Basic auth username (optional) |
| `FORWARD_PASS` | (empty) | HTTP Basic auth password (optional) |
| `FORWARD_VERIFY_TLS` | `true` | Verify upstream TLS cert. Set `false` for self-signed upstreams. |
| `FORWARD_FORMAT` | `json` | `json` or `text` |
| `FORWARD_TIMEOUT_S` | `5` | Upstream request timeout |
| `LOG_LEVEL` | `INFO` | Standard Python logging level |

## Loxone integration

The middleware is designed to feed a Loxone Miniserver via an HTTP **Virtual Text Input**. A ready-to-paste PicoC parser for the Loxone *Programmer* block lives under [`loxone/picoc/`](loxone/picoc/):

- [`parse_ekey_json.c`](loxone/picoc/parse_ekey_json.c) — use with `FORWARD_FORMAT=json`
- [`parse_ekey_text.c`](loxone/picoc/parse_ekey_text.c) — use with `FORWARD_FORMAT=text` (lighter, recommended for PicoC)

Both expose the same outputs:

| Output | Meaning |
|--------|---------|
| `Txt1` | `userId` |
| `Txt2` | `function` name (falls back to `timestamp` if function is empty) |
| `Txt3` | `deviceId` |
| `O1`   | `fingerIndex` (1–5 right hand, negative = left) |
| `O2`   | `1` if last scan was `grant`, else `0` |

### Example wiring

![Loxone config example](loxone/config-example.png)

Left-to-right:

1. **Native Fingerprint blocks** (`Fingerprint Door1`, `Fingerprint Door2`, …) open the door directly — this is the real, safety-critical path and does **not** depend on the middleware.
2. Their outputs are ORed (`eKey OR`) and fed through a short impulse trigger so downstream logic (e.g. *trigger light*) is pulsed, not held.
3. A **Virtual Text Input `api_ekey`** receives the POST from the middleware and drives `T1` of the *Get User from eKey String* Programmer block (the PicoC parser).
4. The parser's `Txt1` (userId) and `O2` (grant/deny) feed an **eKey User Mapping** block, which resolves the user ID to a human-readable name and a numeric index.
5. The text output is sent to the *Standard Logger*; the numeric output is gated by a `≥`-comparator that pulses the *I: Haus betreten* impulse input — combined with the eKey trigger, so it only fires briefly on a granted scan.

### Miniserver-side setup

- **Virtual Text Input** named `api_ekey`, command recognition matching the middleware payload (e.g. `\v` for JSON, or the field separator for text mode).
- **HTTP route**: point `FORWARD_URL` at `http://<miniserver>/dev/sps/io/api_ekey/<value>` or the Webservice equivalent; set `FORWARD_USER` / `FORWARD_PASS` for the Miniserver user.
- If the Miniserver uses a self-signed certificate, set `FORWARD_VERIFY_TLS=false`.

## Run locally

```bash
uv sync
uv run python ekey_bionyx_middleware.py
```

Or with plain pip:

```bash
pip install -e .
ekey-bionyx-middleware
```

## Test with curl

```bash
# Send a fake action (only useful with pairing enabled)
curl -X POST http://localhost:8081/action/garage

# Send a fake webhook
curl -X POST -H 'Content-Type: application/json' \
  -d '{"type":10,"result":10,"params":{"userId":"u1","fingerIndex":1},"acqDevId":"dev1"}' \
  http://localhost:8081/hook_ekey/
```

## License

[MIT](LICENSE)
