"""
LoxBridge

A small local broker between devices and a Loxone Miniserver. It accepts
unauthenticated, plain-HTTP calls on the LAN and converts them into the
authenticated (and optionally TLS) calls the Miniserver expects — so device
credentials never live on the device or on the wire.

Two device families are supported today:

  ekey bionyx  — receives fingerprint webhooks (with optional per-finger action
                 pairing) and forwards a combined event upstream (FORWARD_*).

  myStrom      — the WiFi Switch can only fire plain-HTTP callbacks (no HTTPS).
                 It calls LoxBridge with no credentials; LoxBridge maps the
                 event to a Loxone Virtual Input and calls the Miniserver over
                 HTTPS with Basic auth (LOXONE_*). Optionally also translates
                 Loxone -> myStrom relay control.

Inbound is gated by an IP allowlist (ALLOWED_IPS), not a password.
"""

import json
import logging
import os
import re
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
from dataclasses import dataclass

import requests
import urllib3
from dotenv import load_dotenv

# Load the .env that sits next to this script (works under procd, whose CWD
# is /), falling back to CWD for local development. Values containing JSON
# (MYSTROM_*) survive this — unlike shell-based env injection, which strips
# the quotes.
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
load_dotenv()


# --- Configuration ---

@dataclass(frozen=True)
class Config:
    listen_host: str = os.environ.get("LISTEN_HOST", "0.0.0.0")
    listen_port: int = int(os.environ.get("LISTEN_PORT", "8081"))
    webhook_path: str = os.environ.get("WEBHOOK_PATH", "/hook_ekey/")
    action_path: str = os.environ.get("ACTION_PATH", "/action/")

    # If > 0, buffer whichever half (webhook or per-finger action) arrives
    # first for that many seconds and forward a single combined event when
    # the partner arrives. Set to 0 to disable pairing entirely — the
    # webhook is forwarded immediately and action POSTs are ignored.
    pair_window_s: float = float(os.environ.get("ACTION_PAIR_WINDOW_S", "0"))

    # Upstream forwarding (ekey path)
    forward_url: str = os.environ.get("FORWARD_URL", "")
    forward_user: str = os.environ.get("FORWARD_USER", "")
    forward_pass: str = os.environ.get("FORWARD_PASS", "")
    forward_verify_tls: bool = os.environ.get("FORWARD_VERIFY_TLS", "true").lower() in ("true", "1", "yes")
    forward_format: str = os.environ.get("FORWARD_FORMAT", "json").lower()
    forward_timeout_s: float = float(os.environ.get("FORWARD_TIMEOUT_S", "5"))

    # Loxone Miniserver target (myStrom / generic proxy routes)
    loxone_base: str = os.environ.get("LOXONE_BASE", "")            # e.g. https://192.168.24.12
    loxone_user: str = os.environ.get("LOXONE_USER", "")
    loxone_pass: str = os.environ.get("LOXONE_PASS", "")
    loxone_verify_tls: bool = os.environ.get("LOXONE_VERIFY_TLS", "false").lower() in ("true", "1", "yes")
    loxone_timeout_s: float = float(os.environ.get("LOXONE_TIMEOUT_S", "5"))

    # Listener TLS
    tls_enabled: bool = os.environ.get("TLS_ENABLED", "false").lower() in ("true", "1", "yes")
    ssl_cert: str = os.environ.get("SSL_CERT", "")
    ssl_key: str = os.environ.get("SSL_KEY", "")

    # Optional second listener: plain HTTP, proxy routes only. Needed because
    # myStrom devices cannot speak HTTPS — when the main listener has TLS
    # enabled (for ekey), the plugs deliver their events here instead.
    # 0 disables it.
    plain_http_port: int = int(os.environ.get("PLAIN_HTTP_PORT", "0"))

    log_level: str = os.environ.get("LOG_LEVEL", "INFO")
    allowed_ips: tuple = tuple(
        ip.strip() for ip in os.environ.get("ALLOWED_IPS", "").split(",") if ip.strip()
    )


cfg = Config()

# myStrom maps (kept out of the frozen dataclass — dataclasses reject dict
# defaults; these are parsed once at import).
#   MYSTROM_EVENT_MAP : {"<plug>/<action>": "<vi>/<value>"}  e.g. {"plug1/single": "MyStrom1Btn/pulse"}
#       device -> Loxone:  GET <LOXONE_BASE>/dev/sps/io/<vi>/<value>
#   MYSTROM_PLUGS     : {"<plug>": "<ip>"}                    e.g. {"plug1": "192.168.24.38"}
#       Loxone -> device (optional): on/off/toggle the relay
MYSTROM_EVENT_MAP: dict = json.loads(os.environ.get("MYSTROM_EVENT_MAP", "{}"))
MYSTROM_PLUGS: dict = json.loads(os.environ.get("MYSTROM_PLUGS", "{}"))

if not cfg.forward_verify_tls or not cfg.loxone_verify_tls:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# --- Logging ---

logging.basicConfig(
    level=getattr(logging, cfg.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("loxbridge")


# --- ekey Event Parsing ---

RESULT_GRANTED = 10


def parse_event(data: dict) -> dict:
    """Extract relevant fields from an ekey webhook payload."""
    params = data.get("params", {})
    result = data.get("result", 0)
    return {
        "user_id": params.get("userId", "unknown"),
        "finger_index": params.get("fingerIndex", 0),
        "device_id": data.get("acqDevId", "unknown"),
        "action": "grant" if result == RESULT_GRANTED else "deny",
    }


# --- Forwarding (ekey upstream) ---

_session = requests.Session()
if cfg.forward_user or cfg.forward_pass:
    _session.auth = (cfg.forward_user, cfg.forward_pass)
_session.verify = cfg.forward_verify_tls


def _build_payload(event: dict) -> tuple[str, str]:
    """Return (body, content_type) for the configured forward format."""
    function = event.get("function", "")
    timestamp = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    if cfg.forward_format == "json":
        body = json.dumps({
            "userId": event["user_id"],
            "result": event["action"],
            "fingerIndex": event["finger_index"],
            "deviceId": event["device_id"],
            "function": function,
            "timestamp": timestamp,
        })
        return body, "application/json"
    # "text" — semicolon-delimited, convenient for systems like Loxone
    body = (
        f"{event['user_id']};{event['action']};{event['finger_index']};"
        f"{event['device_id']};{function};{timestamp}"
    )
    return body, "text/plain"


def forward(event: dict) -> bool:
    """Forward event to the configured upstream. Returns True on 2xx."""
    if not cfg.forward_url:
        log.warning("FORWARD_URL not set; dropping event")
        return False
    body, content_type = _build_payload(event)
    try:
        resp = _session.post(
            cfg.forward_url,
            data=body,
            headers={"Content-Type": content_type},
            timeout=cfg.forward_timeout_s,
        )
        log.info(f"forward: {resp.status_code} | sent: {body}")
        return 200 <= resp.status_code < 300
    except requests.exceptions.RequestException as e:
        log.error(f"forward error: {e}")
        return False


# --- Loxone / myStrom proxy calls ---

_lox_session = requests.Session()
if cfg.loxone_user or cfg.loxone_pass:
    _lox_session.auth = (cfg.loxone_user, cfg.loxone_pass)
_lox_session.verify = cfg.loxone_verify_tls

_plug_session = requests.Session()


def call_loxone_io(command: str) -> bool:
    """GET <LOXONE_BASE>/dev/sps/io/<command> with Basic auth (and TLS).

    `command` is the Virtual-Input part, e.g. "MyStrom1Btn/pulse". Credentials
    and the TLS choice come from LOXONE_* — never from the calling device.
    """
    if not cfg.loxone_base:
        log.warning("LOXONE_BASE not set; cannot reach Miniserver")
        return False
    url = f"{cfg.loxone_base.rstrip('/')}/dev/sps/io/{command.lstrip('/')}"
    try:
        resp = _lox_session.get(url, timeout=cfg.loxone_timeout_s)
        log.info(f"loxone: {resp.status_code} {url}")
        return 200 <= resp.status_code < 300
    except requests.exceptions.RequestException as e:
        log.error(f"loxone error: {e}")
        return False


def call_mystrom(url: str) -> bool:
    """GET a myStrom REST URL (plain HTTP; the device has no auth)."""
    try:
        resp = _plug_session.get(url, timeout=cfg.forward_timeout_s)
        log.info(f"mystrom: {resp.status_code} {url}")
        return 200 <= resp.status_code < 300
    except requests.exceptions.RequestException as e:
        log.error(f"mystrom error: {e}")
        return False


# --- Pairing buffer (optional) ---

_pair_lock = threading.Lock()
_pending_webhook: tuple | None = None
_pending_action: tuple | None = None
_flush_timer: threading.Timer | None = None


def _expire_locked(now: float) -> None:
    global _pending_webhook, _pending_action
    if _pending_webhook and now - _pending_webhook[0] > cfg.pair_window_s:
        _pending_webhook = None
    if _pending_action and now - _pending_action[0] > cfg.pair_window_s:
        _pending_action = None


def _schedule_flush_locked() -> None:
    global _flush_timer
    if _flush_timer is not None:
        _flush_timer.cancel()
    _flush_timer = threading.Timer(cfg.pair_window_s, _flush_lone_webhook)
    _flush_timer.daemon = True
    _flush_timer.start()


def receive_webhook(event: dict) -> None:
    if cfg.pair_window_s <= 0:
        forward({**event, "function": ""})
        return

    global _pending_webhook, _pending_action
    forward_event = None
    schedule_flush = False
    with _pair_lock:
        now = time.monotonic()
        _expire_locked(now)
        if _pending_action:
            forward_event = {**event, "function": _pending_action[1]}
            _pending_action = None
        else:
            _pending_webhook = (now, event)
            schedule_flush = True
    if forward_event:
        forward(forward_event)
    elif schedule_flush:
        with _pair_lock:
            _schedule_flush_locked()


def receive_action(name: str) -> None:
    if cfg.pair_window_s <= 0:
        log.warning(f"action '{name}' received but pairing is disabled; ignoring")
        return

    global _pending_webhook, _pending_action
    forward_event = None
    with _pair_lock:
        now = time.monotonic()
        _expire_locked(now)
        if _pending_webhook:
            forward_event = {**_pending_webhook[1], "function": name}
            _pending_webhook = None
        else:
            _pending_action = (now, name)
    if forward_event:
        forward(forward_event)


def _flush_lone_webhook() -> None:
    global _pending_webhook
    forward_event = None
    with _pair_lock:
        if _pending_webhook:
            forward_event = {**_pending_webhook[1], "function": ""}
            _pending_webhook = None
    if forward_event:
        log.info("No action received within pairing window; forwarding webhook alone")
        forward(forward_event)


# --- HTTP Handler ---

_ACTION_PATH_RE = re.compile(
    rf"^{re.escape(cfg.action_path.rstrip('/'))}/(?P<name>[A-Za-z0-9_\-]+)/?$"
)
_WEBHOOK_PATH_RE = re.compile(
    rf"^{re.escape(cfg.webhook_path.rstrip('/'))}(?:/.*)?$"
)
# Proxy routes (served on GET and POST — myStrom fires GET via get://)
_MYSTROM_RE = re.compile(r"^/mystrom/(?P<plug>[A-Za-z0-9_\-]+)/(?P<action>[A-Za-z0-9_\-]+)/?$")
_LOX_MYSTROM_RE = re.compile(r"^/loxone/mystrom/(?P<plug>[A-Za-z0-9_\-]+)/(?P<cmd>on|off|toggle)/?$")


class Handler(BaseHTTPRequestHandler):
    # When True (see ProxyOnlyHandler), only the /mystrom and /loxone proxy
    # routes are served — the ekey webhook/action endpoints stay TLS-only.
    proxy_only = False

    def do_POST(self):
        if not self._is_allowed():
            return

        path = urlparse(self.path).path

        if self.proxy_only:
            if not self._try_proxy_routes(path):
                self._respond(404, b"Not Found")
            return

        m = _ACTION_PATH_RE.match(path)
        if m:
            name = m.group("name")
            log.info(f"action: {name}")
            receive_action(name)
            self._respond(200, b"OK")
            return

        if self._try_proxy_routes(path):
            return

        if not _WEBHOOK_PATH_RE.match(path):
            log.warning(f"Unknown POST path: {path}")
            self._respond(404, b"Not Found")
            return

        body = self._read_body()
        if body is None:
            return

        event = parse_event(body)
        log.info(f"webhook: {event['user_id']} | {event['action']} | finger:{event['finger_index']}")
        log.debug(f"Full event: {json.dumps(body)}")

        receive_webhook(event)
        self._respond(200, b"OK")

    def do_GET(self):
        if not self._is_allowed():
            return
        if self._try_proxy_routes(urlparse(self.path).path):
            return
        self._respond(200, b"loxbridge running")

    # --- proxy routing (shared by GET + POST) ---

    def _try_proxy_routes(self, path: str) -> bool:
        m = _MYSTROM_RE.match(path)
        if m:
            self._handle_mystrom_event(m.group("plug"), m.group("action"))
            return True
        m = _LOX_MYSTROM_RE.match(path)
        if m:
            self._handle_loxone_to_mystrom(m.group("plug"), m.group("cmd"))
            return True
        return False

    def _handle_mystrom_event(self, plug: str, action: str) -> None:
        """Device -> Loxone: map a (plug, action) to a Loxone Virtual Input."""
        key = f"{plug}/{action}"
        target = MYSTROM_EVENT_MAP.get(key)
        if not target:
            log.warning(f"mystrom event '{key}' not in MYSTROM_EVENT_MAP; ignoring")
            self._respond(404, b"Unmapped event")
            return
        ok = call_loxone_io(target)
        log.info(f"mystrom event {key} -> loxone {target} ({'ok' if ok else 'fail'})")
        self._respond(200 if ok else 502, b"OK" if ok else b"Upstream error")

    def _handle_loxone_to_mystrom(self, plug: str, cmd: str) -> None:
        """Loxone -> device (optional): on/off/toggle a plug relay by name."""
        ip = MYSTROM_PLUGS.get(plug)
        if not ip:
            log.warning(f"loxone->mystrom: unknown plug '{plug}'")
            self._respond(404, b"Unknown plug")
            return
        if cmd == "toggle":
            ok = call_mystrom(f"http://{ip}/toggle")
        else:
            ok = call_mystrom(f"http://{ip}/relay?state={1 if cmd == 'on' else 0}")
        self._respond(200 if ok else 502, b"OK" if ok else b"Upstream error")

    # --- helpers ---

    def _is_allowed(self) -> bool:
        if not cfg.allowed_ips:
            return True
        if self.client_address[0] in cfg.allowed_ips:
            return True
        log.warning(f"Blocked: {self.client_address[0]}")
        self._respond(403, b"Forbidden")
        return False

    def _read_body(self) -> dict | None:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            log.warning(f"Invalid JSON: {raw.decode(errors='replace')}")
            self._respond(400, b"Invalid JSON")
            return None

    def _respond(self, code: int, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        log.debug(f"{self.address_string()} - {format % args}")


class ProxyOnlyHandler(Handler):
    proxy_only = True


# --- TLS ---

def ensure_cert():
    """Generate a self-signed certificate if none exists at the configured paths."""
    if not cfg.ssl_cert or not cfg.ssl_key:
        raise RuntimeError("TLS_ENABLED=true requires SSL_CERT and SSL_KEY paths")
    if os.path.exists(cfg.ssl_cert) and os.path.exists(cfg.ssl_key):
        return
    log.info("Generating self-signed TLS certificate...")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", cfg.ssl_key, "-out", cfg.ssl_cert,
        "-days", "3650", "-nodes", "-subj", "/CN=loxbridge",
    ], check=True, capture_output=True)
    os.chmod(cfg.ssl_key, 0o600)


# --- Main ---

def main():
    server = ThreadingHTTPServer((cfg.listen_host, cfg.listen_port), Handler)

    if cfg.tls_enabled:
        ensure_cert()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cfg.ssl_cert, cfg.ssl_key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)

    # Optional plain-HTTP listener for devices that can't speak TLS (myStrom).
    # Serves only the proxy routes; ekey endpoints remain on the main listener.
    if cfg.plain_http_port > 0:
        plain = ThreadingHTTPServer((cfg.listen_host, cfg.plain_http_port), ProxyOnlyHandler)
        threading.Thread(target=plain.serve_forever, daemon=True).start()
        log.info(f"Plain-HTTP proxy listener on http://{cfg.listen_host}:{cfg.plain_http_port} (myStrom routes only)")

    proto = "https" if cfg.tls_enabled else "http"
    log.info(f"LoxBridge listening on {proto}://{cfg.listen_host}:{cfg.listen_port}")
    log.info(f"ekey webhook path: {cfg.webhook_path.rstrip('/')}")
    if cfg.pair_window_s > 0:
        log.info(f"ekey action path: {cfg.action_path.rstrip('/')}/<name> (pairing window: {cfg.pair_window_s}s)")
    else:
        log.info("ekey action pairing: disabled")
    log.info(f"ekey forwarding to {cfg.forward_url or '(unset)'}")
    if MYSTROM_EVENT_MAP:
        log.info(f"myStrom events -> Loxone ({cfg.loxone_base or 'LOXONE_BASE unset!'}): {list(MYSTROM_EVENT_MAP)}")
    if MYSTROM_PLUGS:
        log.info(f"myStrom relay control for plugs: {list(MYSTROM_PLUGS)}")
    if cfg.allowed_ips:
        log.info(f"Allowed IPs: {', '.join(cfg.allowed_ips)}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Shutting down...")
        server.server_close()


if __name__ == "__main__":
    main()
