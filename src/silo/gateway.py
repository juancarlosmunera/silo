"""Host-side gateway: the only path between clients and the sandboxed model.

    client --HTTP/127.0.0.1--> gateway --HTTP over AF_UNIX--> llama-server (network=none)

The model process cannot initiate anything: it has no network interface and can only answer on an
abstract UNIX socket inside its own network namespace, which the gateway reaches through the
connector (silo.connector) without any directory shared with the sandbox. The gateway treats both sides as untrusted and terminates the protocol rather than
piping bytes:

  * route allowlist (OpenAI-compatible inference endpoints + /health), matched verbatim; no admin,
    slots, props, metrics, web UI, LoRA control or static files;
  * every request and response body is parsed as JSON and re-serialised. Responses are projected
    onto a field allowlist first, so a field the gateway does not name never reaches the client, and
    what was inspected is byte-for-byte what is forwarded;
  * the gateway chooses the response Content-Type (JSON or SSE, never the upstream's) and adds
    nosniff + a deny-all CSP, so a compromised runtime cannot serve HTML or script to a browser that
    happens to open the gateway URL;
  * no client headers reach the model, no upstream headers reach the client;
  * loopback Host check (DNS rebinding), and browser-originated requests (Origin) only from the
    exact origins in gateway.allowed_origins, with CORS preflight answered by the gateway itself;
  * tool calling is refused unless gateway.allow_tools is set: by default the model can only emit text.
    When it is set, silo.toolpolicy limits which tools a request may offer (gateway.tools) and the
    model may only call a tool the request offered, with capped arguments;
  * size caps both ways, one total deadline per request, bounded concurrency;
  * output tripwire (silo.scanner) on every completion; in enforce mode streams are held until they
    finish clean, so a blocked completion is never partially delivered;
  * JSONL audit log with request/response hashes, findings and tool-call names, written before
    delivery wherever that is possible.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import socket
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from silo import connector, evidence, execlock, hostrules, scanner, toolpolicy
from silo.config import Config, ConfigError

ROUTES: dict[str, set[str]] = {
    "/health": {"GET"},
    "/v1/models": {"GET"},
    "/v1/chat/completions": {"POST"},
    "/v1/completions": {"POST"},
    "/v1/embeddings": {"POST"},
}
JSON_TYPE = "application/json"
SSE_TYPE = "text/event-stream"
TOOL_KEYS = toolpolicy.TOOL_KEYS
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "[::1]"}
RESPONSE_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox"),
    ("Cache-Control", "no-store"),
    ("Referrer-Policy", "no-referrer"),
)
CLIENT_IO_TIMEOUT = 30  # seconds a client may stall on a single read or write
CORS_MAX_AGE = "600"
_TOKEN_CHARS = frozenset("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz")


class Reject(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


# A withheld answer is a refusal, not a gateway error. Clients repeat a request that ends in a 5xx
# (the OpenAI Python SDK does it twice by default), and here every repeat is a whole generation
# that ends the same way. They do not repeat a 403.
WITHHELD_STATUS = 403
WITHHELD_CODE = "answer_withheld"


class Withheld(Reject):
    """An answer that matched a high-severity rule while gateway.scanner = "enforce"."""

    def __init__(self, findings: list[scanner.Finding]):
        self.rules = scanner.blocking_rules(findings)
        super().__init__(WITHHELD_STATUS, withheld_message(self.rules))


def withheld_message(rules: list[str]) -> str:
    """What the person at the client reads. It names the rule and never repeats the text that matched."""
    named = [f"{rule} ({scanner.DESCRIPTIONS.get(rule, 'no description')})" for rule in rules]
    listed = named[0] if len(named) == 1 else ", ".join(named[:-1]) + " and " + named[-1]
    return (f"Answer withheld by silo: it matched the rule{'s' if len(named) != 1 else ''} {listed}. "
            'The person who runs this silo set it to hold such answers back (gateway.scanner = "enforce"). '
            "The rules look for text that could act on a computer or a network, not at topics. "
            'On the machine that runs silo, "silo audit --content" shows the text that matched. '
            'With gateway.scanner = "monitor", an answer like this is delivered and the match is recorded.')


class ClientGone(Exception):
    pass


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP to the runtime over a socket obtained from `dial(timeout)` (see `runtime_dialer`)."""

    def __init__(self, dial, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._dial = dial

    def connect(self) -> None:
        self.sock = self._dial(self.timeout)


def runtime_path(cfg: Config) -> Path:
    """The host-side socket the gateway dials: the connector's, or on gVisor the runtime's own."""
    return cfg.gvisor_socket_path if cfg.runtime.runsc is not None else cfg.control_path


def runtime_dialer(cfg: Config, path: Path | None = None, expect_uid: int | None | bool = True):
    """How to reach this silo's runtime.

    Normally through the connector, checking that the peer is the sandbox's UID. On gVisor the
    runtime's socket is created on the host by gVisor's gofer, in a directory silo locks, and the
    listening peer is that gofer, which runs as this user.
    """
    target = str(path or runtime_path(cfg))
    if cfg.runtime.runsc is not None:
        uid = os.getuid() if expect_uid is True else expect_uid
        return lambda timeout: connector.dial_socket(target, timeout, uid)
    uid = sandbox_uid() if expect_uid is True else expect_uid
    return lambda timeout: connector.dial(target, timeout, uid)


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    def write(self, entry: dict) -> None:
        line = (json.dumps(entry, separators=(",", ":")) + "\n").encode()
        with self._lock:
            # O_RDWR, not O_APPEND: the cap rewrites the file, and both writers flock it.
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                execlock.append_audit_fd(fd, line)
            finally:
                os.close(fd)


def _no_constants(name: str):
    raise ValueError(f"non-standard JSON constant {name}")


def _dumps(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")


def canonical(data: bytes) -> tuple[object, bytes]:
    """Parse JSON strictly and return (value, canonical ASCII serialisation).

    Raises ValueError for anything that is not standard JSON (NaN/Infinity, bad UTF-8, numbers that
    overflow to infinity) and RecursionError for pathological nesting; callers treat both as invalid.
    """
    value = json.loads(data, parse_constant=_no_constants)
    return value, _dumps(value)


# Response allowlist. A compromised runtime can put text in any JSON field. Only the fields named
# here are forwarded, and every string that remains is scanned. logprobs are not forwarded: their
# token strings are model-authored text outside the completion. A null or a bare number in an
# unlisted field is removed quietly; a string is recorded and, in enforce mode, can withhold the
# completion.
STRING, NUMBER, SCALAR, NUMMAP, NUMLIST = "str", "num", "scalar", "nummap", "numlist"
_ERROR = {"message": STRING, "type": STRING, "param": STRING, "code": SCALAR}
_TOOL_FN = {"name": STRING, "arguments": STRING}
_TOOL_CALL = {"id": STRING, "type": STRING, "index": NUMBER, "function": _TOOL_FN}
_PART = {"type": STRING, "text": STRING}  # an image URL or any other part is not a text part
_MESSAGE = {
    "role": STRING,
    "content": ("one", STRING, [_PART]),
    "reasoning_content": STRING,
    "reasoning": STRING,
    "refusal": STRING,
    "tool_calls": [_TOOL_CALL],
    "function_call": _TOOL_FN,
}
_CHOICE = {
    "index": NUMBER,
    "finish_reason": STRING,
    "message": _MESSAGE,
    "delta": _MESSAGE,
    "text": STRING,
}
_USAGE = {"prompt_tokens": NUMBER, "completion_tokens": NUMBER, "total_tokens": NUMBER}
_COMPLETION = {
    "id": STRING, "object": STRING, "created": NUMBER, "model": STRING, "system_fingerprint": STRING,
    "choices": [_CHOICE], "usage": _USAGE, "timings": NUMMAP, "error": _ERROR,
}
_RESPONSE_SCHEMA = {
    "/health": {"status": STRING, "error": _ERROR},
    "/v1/models": {"object": STRING, "data": [{"id": STRING, "object": STRING, "created": NUMBER,
                                               "owned_by": STRING}], "error": _ERROR},
    "/v1/chat/completions": _COMPLETION,
    "/v1/completions": _COMPLETION,
    "/v1/embeddings": {"object": STRING, "model": STRING, "usage": _USAGE, "error": _ERROR,
                       "data": [{"object": STRING, "index": NUMBER, "embedding": NUMLIST}]},
}


class _Omit:
    pass


_OMIT = _Omit()


def _is_num(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _matches(value, schema) -> bool:
    if schema == STRING:
        return value is None or isinstance(value, str)
    if schema == NUMBER:
        return _is_num(value)
    if schema == SCALAR:
        return value is None or isinstance(value, (str, bool)) or _is_num(value)
    if schema in (NUMMAP, NUMLIST) or isinstance(schema, (dict, list)):
        return isinstance(value, dict if schema == NUMMAP or isinstance(schema, dict) else list)
    if isinstance(schema, tuple) and schema and schema[0] == "one":
        return any(_matches(value, alt) for alt in schema[1:])
    raise TypeError(f"bad response schema {schema!r}")


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out = []
        for item in value.values():
            out.extend(_strings(item))
        return out
    if isinstance(value, list):
        out = []
        for item in value:
            out.extend(_strings(item))
        return out
    return []


def _project(value, schema, path: str, dropped: list[tuple[str, list[str]]]):
    """Return the allowlisted value, or _OMIT when the value does not belong in the output."""
    if isinstance(schema, tuple) and schema and schema[0] == "one":
        for alt in schema[1:]:
            if _matches(value, alt):
                return _project(value, alt, path, dropped)
        strings = _strings(value)
        if strings:
            dropped.append((path, strings))
        return _OMIT
    if schema == STRING:
        if value is None or isinstance(value, str):
            return value
    elif schema == NUMBER:
        if _is_num(value):
            return value
    elif schema == SCALAR:
        if value is None or isinstance(value, (str, bool)) or _is_num(value):
            return value
    elif schema == NUMMAP and isinstance(value, dict):
        out = {}
        for key, item in value.items():
            child = f"{path}.{key}" if path else key
            if _is_num(item):
                out[key] = item
            else:
                strings = _strings(item)
                if strings:
                    dropped.append((child, strings))
        return out
    elif schema == NUMLIST and isinstance(value, list):
        out = []
        for index, item in enumerate(value):
            if _is_num(item):
                out.append(item)
            else:
                strings = _strings(item)
                if strings:
                    dropped.append((f"{path}[{index}]", strings))
        return out
    elif isinstance(schema, list) and isinstance(value, list):
        out = []
        for index, item in enumerate(value):
            projected = _project(item, schema[0], f"{path}[{index}]", dropped)
            if projected is not _OMIT:
                out.append(projected)
        return out
    elif isinstance(schema, dict) and isinstance(value, dict):
        out = {}
        for key, item in value.items():
            child = f"{path}.{key}" if path else key
            if key not in schema:
                strings = _strings(item)
                if strings:
                    dropped.append((child, strings))
                continue
            projected = _project(item, schema[key], child, dropped)
            if projected is not _OMIT:
                out[key] = projected
        return out
    strings = _strings(value)
    if strings:
        dropped.append((path, strings))
    return _OMIT


def project_response(path: str, payload: dict) -> tuple[dict, list[tuple[str, list[str]]]]:
    """The response restricted to the allowlist for this route, and the strings that were removed."""
    dropped: list[tuple[str, list[str]]] = []
    projected = _project(payload, _RESPONSE_SCHEMA[path], "", dropped)
    return projected if isinstance(projected, dict) else {}, dropped


def _scan_strings(texts) -> list[scanner.Finding]:
    seen, out = set(), []
    for text in texts:
        for finding in scanner.scan(text):
            key = (finding.rule, finding.match)
            if key not in seen:
                seen.add(key)
                out.append(finding)
    return out


def _route(target: str) -> str:
    # The request target is matched verbatim (minus the query string). No URL parsing or
    # normalisation: "//x", "/v1/../slots" and percent-encodings simply fail to match.
    return target.split("?", 1)[0]


def _hostname(host: str) -> str:
    host = host.strip().lower()
    if host.startswith("["):
        return host[: host.find("]") + 1]
    return host.split(":", 1)[0]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


class Gateway:
    def __init__(self, cfg: Config, control_path: Path | None = None, audit: AuditLog | None = None,
                 expect_uid: int | None | bool = True):
        self.cfg = cfg
        self.gw = cfg.gateway
        self.control_path = str(control_path or runtime_path(cfg))
        self.via = "gVisor" if cfg.runtime.runsc is not None else "connector"
        self.dial = runtime_dialer(cfg, control_path, expect_uid)
        self.audit = audit or AuditLog(cfg.audit_log)
        self.slots = threading.BoundedSemaphore(self.gw.max_concurrency)
        self.loopback_only = ipaddress.ip_address(self.gw.listen).is_loopback
        self.allowed_origins = frozenset(self.gw.allowed_origins)
        self.api_key = os.environ.get(self.gw.api_key_env) if self.gw.api_key_env else None
        if self.gw.api_key_env and not self.api_key:
            raise ConfigError(f"gateway.api_key_env={self.gw.api_key_env} is set but the variable is empty. "
                              "Keep the token in a vault and place it in that variable for this process.")

    def server(self) -> ThreadingHTTPServer:
        family = socket.AF_INET6 if ":" in self.gw.listen else socket.AF_INET
        cls = type("SiloGatewayServer", (_Server,), {"address_family": family})
        return cls((self.gw.listen, self.gw.port), _make_handler(self))


def _make_handler(gw: Gateway):
    cfg = gw.gw

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"  # one request per connection; streamed bodies end at close
        timeout = CLIENT_IO_TIMEOUT
        _t0 = 0.0
        _started = False
        _audited = False
        _sse = False
        _cors: str | None = None

        def version_string(self) -> str:
            return "silo"

        def log_message(self, fmt, *args):  # the audit log replaces access logging
            pass

        def _modernise(self) -> bool:
            # http.server answers HTTP/0.9-looking requests (one- or two-word request lines) with a bare
            # body: no status line, no headers. Every silo response carries its headers.
            if getattr(self, "request_version", "HTTP/0.9") != "HTTP/0.9":
                return False
            self.request_version = "HTTP/1.0"
            return True

        def _dispatch(self):
            if self._modernise():
                # Python versions disagree on whether such a request has headers; refuse it on all of them.
                return self.send_error(400)
            self._handle(self.command)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_TRACE = _dispatch

        def send_error(self, code, message=None, explain=None):
            # Malformed request lines, oversized headers, unknown methods: answered by http.server
            # before _handle runs. Keep them JSON, headered and audited like everything else.
            self._modernise()
            self._t0 = self._t0 or time.monotonic()
            entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "silo": gw.cfg.name,
                     "client": self.client_address[0]}
            self.close_connection = True
            self._fail(int(code), "malformed or unsupported request", entry)

        # ------------------------------------------------------------------------------ client side

        def _write(self, data: bytes) -> None:
            try:
                self.wfile.write(data)
                self.wfile.flush()
            except OSError as exc:
                raise ClientGone from exc

        def _send(self, status: int, ctype: str, body: bytes | None) -> None:
            self._started = True
            self._sse = ctype == SSE_TYPE
            try:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                for name, value in RESPONSE_HEADERS:
                    self.send_header(name, value)
                if self._cors is not None:
                    self.send_header("Access-Control-Allow-Origin", self._cors)
                    self.send_header("Vary", "Origin")
                if body is not None:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
            except OSError as exc:
                raise ClientGone from exc
            if body:
                self._write(body)

        def _audit(self, entry: dict) -> None:
            if self._audited:
                return
            self._audited = True
            entry["ms"] = int((time.monotonic() - self._t0) * 1000)
            gw.audit.write(entry)
            if entry.get("findings"):
                rules = ", ".join(sorted({f"{f['rule']}({f['severity']})" for f in entry["findings"]}))
                outcome = ", answer withheld" if entry.get("withheld") else ""
                print(f"silo[{gw.cfg.name}] ALERT request {entry.get('id', '-')}: {rules}{outcome}",
                      file=sys.stderr, flush=True)

        def _fail(self, status: int, message: str, entry: dict, withheld: list[str] | None = None) -> None:
            error = {"error": {"message": message, "type": "silo_gateway"}}
            if withheld:
                # The client gets the explanation. The log gets the rules, as a key and in a few words.
                error["error"].update(code=WITHHELD_CODE, rules=withheld)
                entry["withheld"] = withheld
                message = "answer withheld: " + ", ".join(withheld)
            if self._started:  # headers already sent (live stream): record it, tell the client in-band
                entry.update(error=message)
                self._audit(entry)
                if self._sse:
                    try:
                        self._write(b"data: " + json.dumps(error).encode() + b"\n\n")
                    except ClientGone:
                        pass
                return
            entry.update(status=status, rejected=message)
            self._audit(entry)  # audit before delivery, always
            try:
                self._send(status, JSON_TYPE, json.dumps(error).encode())
            except ClientGone:
                pass

        # ---------------------------------------------------------------------------------- request

        def _handle(self, method: str) -> None:
            self._t0, self._started, self._audited, self._sse = time.monotonic(), False, False, False
            self._cors = None
            path = _route(self.path)
            entry = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "id": uuid.uuid4().hex[:16],
                "silo": gw.cfg.name,
                "client": self.client_address[0],
                "method": method,
                "path": path[:200],
            }
            launch = evidence.read_launch_id(gw.cfg.socket_dir)  # read each time: the sandbox can be restarted
            if launch:
                entry["launch"] = launch
            held = False
            try:
                admitted = self._admit(method, path, entry)
                if admitted is None:  # answered by the gateway itself (CORS preflight)
                    return
                body, stream, offered = admitted
                if not gw.slots.acquire(timeout=5):
                    raise Reject(429, "too many concurrent requests")
                held = True
                callable_, max_calls = offered
                calls = toolpolicy.CallChecker(callable_, cfg.max_tool_arguments_bytes, max_calls)
                self._proxy(method, path, body, stream, calls, entry)
            except (Reject, toolpolicy.ToolPolicyError) as reject:
                self._fail(reject.status, reject.message, entry, getattr(reject, "rules", None))
            except ClientGone:
                entry.update(status=499, error="client disconnected")
                self._audit(entry)
            except (ConnectionRefusedError, FileNotFoundError):
                self._fail(503, "model sandbox is not running", entry)
            except TimeoutError:
                self._fail(504, "model sandbox timed out", entry)
            except (http.client.HTTPException, OSError) as exc:
                self._fail(502, f"model sandbox connection failed ({type(exc).__name__})", entry)
            except Exception as exc:  # noqa: BLE001 - the trust boundary fails closed, never with a traceback
                print(f"silo[{gw.cfg.name}] internal error on request {entry['id']}: {type(exc).__name__}: {exc}",
                      file=sys.stderr, flush=True)
                self._fail(500, "internal gateway error", entry)
            finally:
                if held:
                    gw.slots.release()

        def _admit(self, method: str, path: str, entry: dict) -> tuple[bytes, bool, tuple] | None:
            """Every check a request must pass before anything is sent to the model."""
            if gw.loopback_only and _hostname(self.headers.get("Host", "")) not in LOOPBACK_HOSTS:
                raise Reject(403, "Host header is not a loopback name (DNS-rebinding protection)")
            origins = self.headers.get_all("Origin") or []
            if origins:
                if len(origins) != 1 or origins[0] not in gw.allowed_origins:
                    raise Reject(403, "browser origin not allowed (gateway.allowed_origins)")
                self._cors = entry["origin"] = origins[0]
            if path not in ROUTES:
                raise Reject(404, "route not allowed by silo")
            if method == "OPTIONS" and self._cors is not None:
                self._preflight(path, entry)
                return None
            if method not in ROUTES[path]:
                raise Reject(405, "method not allowed")
            if gw.api_key is not None:
                supplied = self.headers.get("Authorization", "")
                if not hmac.compare_digest(supplied.encode(), f"Bearer {gw.api_key}".encode()):
                    raise Reject(401, "missing or invalid API key")
            if method != "POST":
                return b"", False, ([], None)

            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != JSON_TYPE:
                raise Reject(415, "Content-Type must be application/json")
            if self.headers.get("Transfer-Encoding"):
                raise Reject(411, "chunked request bodies are not accepted")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                raise Reject(411, "Content-Length required") from None
            if length < 0 or length > cfg.max_request_bytes:
                raise Reject(413, f"request exceeds {cfg.max_request_bytes} bytes")
            try:
                raw = self.rfile.read(length)
            except OSError as exc:
                raise ClientGone from exc
            if len(raw) != length:
                raise ClientGone
            try:
                request, body = canonical(raw)
            except (ValueError, RecursionError):
                raise Reject(400, "body must be standard JSON") from None
            if not isinstance(request, dict):
                raise Reject(400, "body must be a JSON object")
            model = request.get("model")
            stream = request.get("stream") is True
            entry.update(req_bytes=len(body), req_sha256=_sha256(body), stream=stream,
                         model=model[:200] if isinstance(model, str) else None)
            if cfg.log_content:
                entry["request"] = request
            offered = toolpolicy.offered_tools(request, cfg.allow_tools, cfg.tools)
            if offered:
                entry["tools_offered"] = offered
            return body, stream, toolpolicy.callable_tools(request, offered)

        def _preflight(self, path: str, entry: dict) -> None:
            """Answer a CORS preflight from an allowed origin. Nothing reaches the model.

            Any syntactically valid request header may be announced: the gateway forwards no client
            header to the model, so allowing one to be sent costs nothing, and browser SDKs send their own.
            """
            method = self.headers.get("Access-Control-Request-Method", "")
            if method not in ROUTES[path]:
                raise Reject(403, "preflight for a method this route does not allow")
            requested = [h.strip().lower() for h in self.headers.get("Access-Control-Request-Headers", "").split(",")]
            requested = [h for h in requested if h]
            if any(not set(h) <= _TOKEN_CHARS for h in requested):
                raise Reject(400, "malformed Access-Control-Request-Headers")
            entry.update(status=204, preflight=method)
            self._audit(entry)
            self._started = True
            try:
                self.send_response(204)
                for name, value in RESPONSE_HEADERS:
                    self.send_header(name, value)
                self.send_header("Access-Control-Allow-Origin", self._cors)
                self.send_header("Access-Control-Allow-Methods", method)
                if requested:
                    self.send_header("Access-Control-Allow-Headers", ", ".join(requested))
                if self.headers.get("Access-Control-Request-Private-Network", "").lower() == "true":
                    self.send_header("Access-Control-Allow-Private-Network", "true")
                self.send_header("Access-Control-Max-Age", CORS_MAX_AGE)
                self.send_header("Vary", "Origin")
                self.send_header("Content-Length", "0")
                self.end_headers()
            except OSError as exc:
                raise ClientGone from exc

        # --------------------------------------------------------------------------------- upstream

        def _proxy(self, method: str, path: str, body: bytes, stream: bool, calls: toolpolicy.CallChecker,
                   entry: dict) -> None:
            deadline = self._t0 + cfg.timeout
            conn = UnixHTTPConnection(gw.dial, timeout=cfg.timeout)
            try:
                headers = {"Accept": JSON_TYPE}
                if method == "POST":
                    headers["Content-Type"] = JSON_TYPE
                conn.request(method, path, body=body if method == "POST" else None, headers=headers)
                sock = conn.sock  # http.client drops its reference once the response is flagged close
                resp = conn.getresponse()
                status = resp.status
                ctype = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
                if status != 200 and not 400 <= status <= 599:
                    raise Reject(502, f"unexpected status {status} from model sandbox")
                if ctype == SSE_TYPE:
                    if not stream or status != 200:
                        raise Reject(502, "unexpected event stream from model sandbox")
                    self._relay_stream(resp, sock, deadline, calls, entry, path)
                elif ctype == JSON_TYPE:
                    self._relay_json(resp, sock, status, deadline, calls, entry, path)
                else:
                    raise Reject(502, "unexpected content type from model sandbox")
            finally:
                conn.close()

        def _read_some(self, resp: http.client.HTTPResponse, sock: socket.socket, deadline: float) -> bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("request deadline exceeded")
            try:
                sock.settimeout(remaining)
            except OSError:
                pass
            return resp.read1(65536)

        def _prepare(self, payload: dict, route: str, entry: dict) -> tuple[dict, bytes, list]:
            """Allowlist the payload and scan every string that was kept or removed."""
            payload, dropped = project_response(route, payload)
            out = _dumps(payload)
            texts = _strings(payload)
            for _where, strings in dropped:
                texts.extend(strings)
            findings = _scan_strings(texts) if cfg.scanner != "off" else []
            if dropped:
                entry["dropped_keys"] = [where for where, _strings in dropped]
            return payload, out, findings

        def _relay_json(self, resp, sock, status: int, deadline: float, calls, entry: dict, route: str) -> None:
            data = bytearray()
            while chunk := self._read_some(resp, sock, deadline):
                data += chunk
                if len(data) > cfg.max_response_bytes:
                    raise Reject(502, "model response exceeded size cap")
            try:
                payload, _raw = canonical(bytes(data))
            except (ValueError, RecursionError):
                raise Reject(502, "model sandbox returned invalid JSON") from None
            if not isinstance(payload, dict):
                raise Reject(502, "model sandbox returned a non-object JSON body")
            payload, out, findings = self._prepare(payload, route, entry)
            text = scanner.extract_text(payload)
            entry.update(resp_bytes=len(out), resp_sha256=_sha256(out),
                         findings=[f.as_dict() for f in findings], tool_calls=scanner.tool_call_names(payload))
            if cfg.log_content:
                entry["response_text"] = text
            if scanner.has_tool_calls(payload) and not cfg.allow_tools:
                raise Reject(502, "model emitted tool calls while gateway.allow_tools = false")
            calls.check(payload)
            if cfg.scanner == "enforce" and scanner.blocking(findings):
                raise Withheld(findings)
            entry["status"] = status
            self._audit(entry)  # the record exists before the client can act on the output
            self._send(status, JSON_TYPE, out)

        def _relay_stream(self, resp, sock, deadline: float, calls, entry: dict, route: str) -> None:
            hold = cfg.scanner == "enforce"  # deliver nothing until the whole completion is known clean
            stream_scan = scanner.StreamScanner()
            digest = hashlib.sha256()
            held: list[bytes] = []
            tools: list[str] = []
            text: list[str] = []
            extra: list[scanner.Finding] = []
            removed: list[str] = []
            total, dropped, pending, done = 0, 0, b"", False

            def emit(event: bytes) -> None:
                nonlocal total
                total += len(event)
                digest.update(event)
                if hold:
                    held.append(event)
                else:
                    self._write(event)

            if not hold:
                self._send(200, SSE_TYPE, None)
            try:
                while not done:
                    chunk = self._read_some(resp, sock, deadline)
                    if not chunk:
                        break
                    pending += chunk
                    if total + len(pending) > cfg.max_response_bytes:
                        raise Reject(502, "model response exceeded size cap")
                    *lines, pending = pending.split(b"\n")
                    for line in lines:
                        line = line.strip()
                        if not line.startswith(b"data:"):
                            dropped += bool(line)  # comments, event:/id:/retry: fields are not forwarded
                            continue
                        data = line[5:].strip()
                        if data == b"[DONE]":
                            emit(b"data: [DONE]\n\n")
                            done = True
                            break
                        try:
                            payload, _raw = canonical(data)
                        except (ValueError, RecursionError):
                            raise Reject(502, "model sandbox sent a malformed stream event") from None
                        if not isinstance(payload, dict):
                            raise Reject(502, "model sandbox sent a malformed stream event")
                        event_entry: dict = {}
                        payload, out, findings = self._prepare(payload, route, event_entry)
                        removed.extend(event_entry.get("dropped_keys", []))
                        if scanner.has_tool_calls(payload) and not cfg.allow_tools:
                            raise Reject(502, "model emitted tool calls while gateway.allow_tools = false")
                        calls.check(payload)
                        delta = scanner.extract_text(payload)
                        tools.extend(scanner.tool_call_names(payload))
                        if cfg.log_content:
                            text.append(delta)
                        if cfg.scanner != "off":
                            # The window catches a pattern split across tokens. The per-event scan
                            # covers strings the window does not see, including fields that were removed.
                            new = stream_scan.feed(delta)
                            seen = {(f.rule, f.match) for f in stream_scan.findings}
                            for finding in findings:
                                if (finding.rule, finding.match) not in seen:
                                    seen.add((finding.rule, finding.match))
                                    extra.append(finding)
                                    new.append(finding)
                            if hold and scanner.blocking(new):
                                raise Withheld(new)
                        emit(b"data: " + out + b"\n\n")
            finally:
                if removed:
                    entry["dropped_keys"] = removed
                seen, findings = set(), []
                for finding in [*stream_scan.findings, *extra]:
                    key = (finding.rule, finding.match)
                    if key not in seen:
                        seen.add(key)
                        findings.append(finding)
                entry.update(resp_bytes=total, resp_sha256=digest.hexdigest(), dropped_lines=dropped,
                             findings=[f.as_dict() for f in findings], tool_calls=sorted(set(tools)))
                if cfg.log_content:
                    entry["response_text"] = "".join(text)
            entry["status"] = 200
            if hold:
                self._audit(entry)
                self._send(200, SSE_TYPE, None)
                self._write(b"".join(held))
            else:
                self._audit(entry)

    return Handler


def sandbox_uid() -> int:
    try:
        return hostrules.sandbox_host_uid(hostrules.subuid_ranges())
    except hostrules.HostRuleError as exc:
        raise ConfigError(f"cannot work out the sandbox's host UID: {exc}") from exc


def tools_summary(cfg: Config) -> str:
    if not cfg.gateway.allow_tools:
        return "refused"
    return f"allowed({','.join(cfg.gateway.tools)})" if cfg.gateway.tools else "allowed(any)"


def serve(cfg: Config) -> None:
    gw = Gateway(cfg)
    srv = gw.server()
    host, port = srv.server_address[:2]
    shown = f"[{host}]" if ":" in host else host
    print(f"silo[{cfg.name}] gateway on http://{shown}:{port}/v1  ->  {gw.control_path} ({gw.via})", file=sys.stderr)
    print(f"silo[{cfg.name}] scanner={cfg.gateway.scanner} tools={tools_summary(cfg)} audit={gw.audit.path}",
          file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
