# LoxBridge

A small local broker between devices and a **Loxone Miniserver**. It accepts
**unauthenticated, plain-HTTP** calls on the LAN and converts them into the
**authenticated (and optionally TLS)** calls the Miniserver expects — so device
credentials never live on the device or travel the wire.

Originally `ekey-bionyx-middleware`; renamed because it now serves more than ekey.

## Why

Some devices can't speak HTTPS or hold credentials safely:

- **ekey bionyx** fires fingerprint webhooks that you want enriched (per-finger
  function) and forwarded to Loxone.
- **myStrom WiFi Switch** can only fire **plain-HTTP** callbacks (its `get://`
  prefix replaces `http`; there is no `https` form) — so you don't want to
  embed Miniserver credentials in the plug.

LoxBridge sits in the middle: devices call it with no secrets; it calls Loxone
with Basic auth over HTTPS.

```
ekey bionyx  ─webhook(+action)──▶┐
                                 │   ┌──────────────┐   Basic auth + HTTPS
myStrom      ─get:// (no creds)──┼──▶│  LoxBridge   │──────────────────────▶ Loxone
                                 │   └──────────────┘   (creds live here only)
Loxone  ─http (optional)─────────┘   relay control ───────────────────────▶ myStrom
```

## Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `<WEBHOOK_PATH>...` | ekey bionyx webhook (JSON). Prefix-match, device suffixes OK. |
| `POST` | `<ACTION_PATH><function>` | ekey per-finger action (empty body OK). |
| `GET`/`POST` | `/mystrom/<plug>/<action>` | myStrom event → mapped Loxone Virtual Input. |
| `GET`/`POST` | `/loxone/mystrom/<plug>/<on\|off\|toggle>` | Loxone → myStrom relay (optional). |
| `GET`  | any other | Health check → `200 loxbridge running`. |

Defaults: `WEBHOOK_PATH=/hook_ekey/`, `ACTION_PATH=/action/`.

## myStrom integration

**1. Map events** (`MYSTROM_EVENT_MAP`): `"<plug>/<action>"` → `"<vi>/<value>"`.

**2. Point the plug at LoxBridge** (plain HTTP, no credentials):
```bash
curl -d "single=get://192.168.1.5:8081/mystrom/plug1/single" \
     http://192.168.1.21/api/v1/device/<MAC>
```
> If the main listener has `TLS_ENABLED=true` (e.g. for ekey), set
> `PLAIN_HTTP_PORT` (e.g. `8085`) and point the plugs at **that** port instead —
> myStrom devices cannot speak HTTPS. The plain port serves only the proxy
> routes; ekey endpoints stay TLS-only.

**3. LoxBridge calls Loxone** with auth + TLS:
`GET https://192.168.1.10/dev/sps/io/MyStrom1Btn/pulse`

In Loxone Config, create the matching **Virtual Input** (`MyStrom1Btn`).
Lock inbound down by adding the plug IPs to `ALLOWED_IPS`.

> Security note: the plug→LoxBridge hop is still plain HTTP (the device can't do
> TLS), but it carries **no credentials** — only an event id. The credentialed
> hop (LoxBridge→Loxone) is HTTPS. Restrict `ALLOWED_IPS` to the plug IPs so the
> event can't be forged by other LAN hosts.

Optional reverse direction — control a plug from Loxone:
`GET http://192.168.1.5:8081/loxone/mystrom/plug1/on` (needs `MYSTROM_PLUGS`).

## ekey integration

ekey fires its webhook on every scan; optionally also a per-finger action.
LoxBridge can pair them within a window and forward one combined event.

### What LoxBridge reads from the webhook

Only four fields are used; everything else in the payload is ignored.

| JSON field | Becomes | If missing |
|---|---|---|
| `result` | `grant` when **`10`**, otherwise `deny` | `deny` |
| `params.userId` | user id | `"unknown"` |
| `params.fingerIndex` | finger index | `0` |
| `acqDevId` | device id | `"unknown"` |

```json
{ "type": 10, "result": 10, "time": "2026-05-12T09:28:39Z",
  "ctlDevId": "3300161349250180", "acqDevId": "3300400955634018",
  "params": { "userId": "UserID", "fingerIndex": 1 } }
```

Three things that silently produce empty output:

- `userId` / `fingerIndex` must be **nested under `params`** — top-level copies
  are not read, and you get `unknown` / `0`.
- It is **`acqDevId`** (the scanner), not `ctlDevId` (the controller). The
  controller id is never used.
- `result` is the **integer `10`**, not the string `"grant"`. Anything else is
  a deny.

`type`, `detail`, `time` and `ctlDevId` are discarded. Note in particular that
**the scan timestamp is not reused** — `_build_payload` stamps
`datetime.now()` at forward time, so the timestamp reaching Loxone is the
bridge's clock, roughly one pairing window after the scan.

On a deny (unrecognised finger) ekey sends `params` with **null** values, so the
forwarded event reads `unknown;deny;0;…`.

### What LoxBridge forwards

`FORWARD_FORMAT=json` (default):
```json
{ "userId": "UserID", "result": "grant", "fingerIndex": 1,
  "deviceId": "3300400955634018", "function": "garage",
  "timestamp": "2026-05-12T11:28:39" }
```
`FORWARD_FORMAT=text` (semicolon-delimited, lighter for Loxone PicoC):
```
userID;grant;1;3300400955634018;garage;2026-05-12T11:28:39
```
Finger index: 1 Thumb, 2 Index, 3 Middle, 4 Ring, 5 Little (right hand; left = negative).
A left-hand scan therefore arrives as e.g. `-2`, which is correct, not a parse error.

⚠️ **`deviceId` is not stable across a site.** It is the *acquisition unit* that
performed the scan, so an installation with more than one scanner emits
different ids for the same person. Do not key downstream logic on a single one.

A ready-to-paste PicoC parser for the Loxone *Programmer* block lives under
[`loxone/picoc/`](loxone/picoc/) (`parse_ekey_json.c` / `parse_ekey_text.c`);
see the wiring example image at [`loxone/config-example.png`](loxone/config-example.png).
Native Fingerprint blocks open the door directly — that safety-critical path does
**not** depend on LoxBridge.

## Configuration

Copy `.env.example` to `.env` and edit. All settings are env vars.

| Variable | Default | Description |
|----------|---------|-------------|
| `LISTEN_HOST` | `0.0.0.0` | Listener bind address |
| `LISTEN_PORT` | `8081` | Listener port |
| `WEBHOOK_PATH` | `/hook_ekey/` | URL prefix for the ekey webhook |
| `ACTION_PATH` | `/action/` | URL prefix for per-finger actions |
| `ACTION_PAIR_WINDOW_S` | `0` | Seconds to pair (webhook, action). `0` disables pairing. |
| `ALLOWED_IPS` | (empty) | Comma-separated client IP allowlist (ekey devices + myStrom plugs). Empty = allow all. |
| `TLS_ENABLED` | `false` | Serve over HTTPS (self-signed auto-generated at `SSL_CERT`/`SSL_KEY`). |
| `SSL_CERT` / `SSL_KEY` | — | Listener TLS paths (required when `TLS_ENABLED=true`) |
| `PLAIN_HTTP_PORT` | `0` | Second plain-HTTP listener serving **only** the proxy routes (myStrom can't speak HTTPS). `0` = off. |
| `FORWARD_URL` | — | ekey upstream endpoint URL |
| `FORWARD_USER` / `FORWARD_PASS` | (empty) | ekey upstream Basic auth |
| `FORWARD_VERIFY_TLS` | `true` | Verify ekey upstream TLS cert (`false` for self-signed) |
| `FORWARD_FORMAT` | `json` | `json` or `text` |
| `FORWARD_TIMEOUT_S` | `5` | ekey upstream timeout |
| `LOXONE_BASE` | (empty) | Miniserver base URL for myStrom/proxy routes, e.g. `https://192.168.1.10` |
| `LOXONE_USER` / `LOXONE_PASS` | (empty) | Miniserver Basic auth (lives here, not on devices) |
| `LOXONE_VERIFY_TLS` | `false` | Verify Miniserver TLS cert (`false` = accept self-signed) |
| `LOXONE_TIMEOUT_S` | `5` | Miniserver request timeout |
| `MYSTROM_EVENT_MAP` | `{}` | JSON `{"<plug>/<action>":"<vi>/<value>"}` |
| `MYSTROM_PLUGS` | `{}` | JSON `{"<plug>":"<ip>"}` for relay control |
| `LOG_LEVEL` | `INFO` | Standard Python logging level |

## Run locally

```bash
uv sync
uv run python loxbridge.py
# or:  pip install -e . && loxbridge
```

## Test with curl

```bash
# myStrom event -> Loxone (needs MYSTROM_EVENT_MAP + LOXONE_* set)
curl "http://localhost:8081/mystrom/plug1/single"

# ekey webhook
curl -X POST -H 'Content-Type: application/json' \
  -d '{"type":10,"result":10,"params":{"userId":"u1","fingerIndex":1},"acqDevId":"dev1"}' \
  http://localhost:8081/hook_ekey/
```

## Deployment

LoxBridge is a single Python module with two small dependencies — it runs
anywhere Python 3.9+ runs. Pick whichever fits your environment.

The author's own setup deploys from CI: `.forgejo/workflows/deploy.yml` (Forgejo Actions on a
self-hosted runner) pipes the app files over SSH to a key that may only run a forced deploy
script on the target, which installs, restarts and rolls back if the listener doesn't come up.
Adapt it or ignore it; nothing else depends on it.

### Docker

```bash
cp .env.example .env   # edit your settings
docker build -t loxbridge .
docker run -d --name loxbridge --env-file .env -p 8081:8081 --restart unless-stopped loxbridge
```

### Docker Compose

```bash
cp .env.example .env   # edit your settings
docker compose up -d
```

The provided [`docker-compose.yml`](docker-compose.yml) includes a healthcheck
and commented-out lines for the optional `PLAIN_HTTP_PORT` and a TLS cert
volume. Note: Docker's env-file format passes values verbatim, so the JSON
settings (`MYSTROM_*`) work as-is.

### systemd (bare Linux host)

```bash
sudo mkdir -p /opt/loxbridge && cd /opt/loxbridge
# copy loxbridge.py, pyproject.toml and your .env here, then:
python3 -m venv .venv && .venv/bin/pip install .
```

`/etc/systemd/system/loxbridge.service`:

```ini
[Unit]
Description=LoxBridge — device-to-Loxone broker
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/loxbridge/.venv/bin/python /opt/loxbridge/loxbridge.py
WorkingDirectory=/opt/loxbridge
Restart=on-failure
DynamicUser=yes

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now loxbridge
```

### OpenWrt / procd (router)

Same layout as systemd (`/opt/loxbridge` + venv). `/etc/init.d/loxbridge`:

```sh
#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /opt/loxbridge/.venv/bin/python /opt/loxbridge/loxbridge.py
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
```

```sh
chmod +x /etc/init.d/loxbridge && /etc/init.d/loxbridge enable && /etc/init.d/loxbridge start
```

> Note for systemd/procd: LoxBridge loads the `.env` **next to the script**
> itself — do not inject the env through the shell (e.g. `cat .env | xargs`),
> which strips quotes and corrupts the JSON values.

## Troubleshooting

**Every call returns 403 and nothing is logged as a webhook.**
`ALLOWED_IPS` is enforced at the top of `do_POST`, *before* the path or body is
looked at, so a device that moved to a new DHCP address is rejected without
ever being parsed. This reads as "the webhook stopped firing" when it is in
fact arriving. Check for `Blocked: <ip>` in the log and either allowlist that
address or give the device a static lease. Empty `ALLOWED_IPS` = allow all.

**Under OpenWrt/procd the logs look empty.**
procd sends stdout/stderr to syslog tagged with the **binary** name, so the
entries appear under `python`, not `loxbridge`:

```sh
logread | grep 'python\['        # not: logread | grep loxbridge
```

`/etc/init.d/loxbridge status` reports `running` either way, so an empty grep
means the wrong tag rather than a dead service.

**The ekey endpoints 404 or refuse the connection.**
With `TLS_ENABLED=true` the main listener is **HTTPS-only** — plain HTTP on
that port fails at the transport layer and does not fall back. Both ekey
endpoints are **POST**; `do_GET` serves only the myStrom proxy routes. If
`PLAIN_HTTP_PORT` is set, that port is **proxy-only by design** and never
serves the ekey webhook or action.

**End-to-end test** from an allowlisted source (`127.0.0.1` if you run it on the
host itself):

```bash
curl -sk -X POST -H 'Content-Type: application/json' \
  -d '{"result":10,"acqDevId":"3300400955634018",
       "params":{"userId":"UserID","fingerIndex":1}}' \
  https://127.0.0.1:8443/hook_ekey/
```

Expect `webhook: UserID | grant | finger:1`, then — one `ACTION_PAIR_WINDOW_S`
later, if no action pairs with it — `forward: 200`.

## License

[MIT](LICENSE)
