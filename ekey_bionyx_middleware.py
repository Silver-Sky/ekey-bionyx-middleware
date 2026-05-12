"""
ekey bionyx Middleware

Receives webhook notifications from an ekey bionyx fingerprint reader and
forwards them to a configurable HTTP endpoint. Optionally pairs each webhook
with a per-finger HTTP action POST so the upstream system also learns which
function was triggered.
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

    # Upstream forwarding
    forward_url: str = os.environ.get("FORWARD_URL", "")
    forward_user: str = os.environ.get("FORWARD_USER", "")
    forward_pass: str = os.environ.get("FORWARD_PASS", "")
    forward_verify_tls: bool = os.environ.get("FORWARD_VERIFY_TLS", "true").lower() in ("true", "1", "yes")
    forward_format: str = os.environ.get("FORWARD_FORMAT", "json").lower()
    forward_timeout_s: float = float(os.environ.get("FORWARD_TIMEOUT_S", "5"))

    # Listener TLS
    tls_enabled: bool = os.environ.get("TLS_ENABLED", "false").lower() in ("true", "1", "yes")
    ssl_cert: str = os.environ.get("SSL_CERT", "")
    ssl_key: str = os.environ.get("SSL_KEY", "")

    log_level: str = os.environ.get("LOG_LEVEL", "INFO")
    allowed_ips: tuple = tuple(
        ip.strip() for ip in os.environ.get("ALLOWED_IPS", "").split(",") if ip.strip()
    )


cfg = Config()

if not cfg.forward_verify_tls:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# --- Logging ---

logging.basicConfig(
    level=getattr(logging, cfg.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("ekey-bionyx-middleware")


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


# --- Forwarding ---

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


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if not self._is_allowed():
            return

        path = urlparse(self.path).path
        m = _ACTION_PATH_RE.match(path)
        if m:
            name = m.group("name")
            log.info(f"action: {name}")
            receive_action(name)
            self._respond(200, b"OK")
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
        self._respond(200, b"ekey-bionyx-middleware running")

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
        "-days", "3650", "-nodes", "-subj", "/CN=ekey-bionyx-middleware",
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

    proto = "https" if cfg.tls_enabled else "http"
    log.info(f"Listening on {proto}://{cfg.listen_host}:{cfg.listen_port}")
    log.info(f"Webhook path: {cfg.webhook_path.rstrip('/')}")
    if cfg.pair_window_s > 0:
        log.info(f"Action path: {cfg.action_path.rstrip('/')}/<name> (pairing window: {cfg.pair_window_s}s)")
    else:
        log.info("Action pairing: disabled")
    log.info(f"Forwarding to {cfg.forward_url or '(unset!)'}")
    if cfg.allowed_ips:
        log.info(f"Allowed IPs: {', '.join(cfg.allowed_ips)}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Shutting down...")
        server.server_close()


if __name__ == "__main__":
    main()
