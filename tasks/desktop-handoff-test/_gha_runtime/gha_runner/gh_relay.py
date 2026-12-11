"""反向 HTTP 中继：把 Host 上的 Gateway 请求/响应复用到 Runner 的一条出站 HTTPS 长轮询通道。

背景：GitHub-hosted runner 的出口策略允许访问 api.github.com、pypi 以及 Cloudflare 代理边缘
（作为 HTTP 客户端），但 **argo 隧道边缘（``region*.v2.argotunnel.com``）完全不可达**
（5 次实测 TCP 000）。于是 Runner 自己起的 cloudflared quick tunnel 永远 530；Host
（住宅网络）的 quick tunnel 正常。方案：**中继跑在 Host**，cloudflared 指向中继的 public
端口，Runner 不跑隧道、只做纯 HTTPS 客户端长轮询。

链路：

    Host 的 InteractiveClient / StateClient
        → http://127.0.0.1:local_port        （任意 method/path/headers/body，仅本机、不鉴权）
        → RelayServer：pending 队列（Condition 等待）
        → https://<quick-tunnel>/v1/relay/pull   （Runner 长轮询 GET，Bearer 鉴权，最长 90s）
        → RelayClient：http.client 转发到 Runner 本地 gateway_url（127.0.0.1:8765）
        → POST /v1/relay/resp                    （状态/头/body_b64 回投，Bearer 鉴权）
        → RelayServer：匹配 id、唤醒 local 调用方，原样回写状态/头/body

安全边界：

- 公网一侧（cloudflared）只暴露 pull / resp 两条路径，两条都要求 ``Authorization: Bearer <token>``；
  校验失败一律 403，比较用 ``hmac.compare_digest``（fail-closed）。
- local 端口只绑 127.0.0.1 且不鉴权，信任边界是本机进程；**不要把 local 端口经隧道暴露出去**。
- 任何日志/异常信息只含错误类型/状态码/请求 id，**绝不回显 token**。
- 单帧上限 32MB（base64 前后同一口径），超限抛 ``RelayError``；请求/响应 body 一律 base64，
  二进制任意字节都可往返。

“未就绪”语义：pull 在没有 pending 请求时以 204 结束，client 立即重新发起下一轮长轮询；
local 调用方等待超时（默认 120s）返回 504，不让调用方挂死。
"""

from __future__ import annotations

import base64
import binascii
import collections
import hmac
import http.client
import json
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from . import relay_ws

__all__ = [
    "MAX_FRAME_BYTES",
    "RelayFrameTooLarge",
    "RelayError",
    "RelayServer",
    "RelayClient",
]

# 单帧上限（原始字节口径：base64 文本按 4:3 折算后比较）
MAX_FRAME_BYTES = 32 * 1024 * 1024
# client 请求 local gateway 的超时（秒）；须小于 local 调用方的默认等待，让 504 前尽量拿到响应
GATEWAY_TIMEOUT = 60.0

PULL_PATH = "/v1/relay/pull"
RESP_PATH = "/v1/relay/resp"
# OIDC 配对入口（路线 1）：Runner 出示 GitHub 签发的 JWT 注册中继凭据。
# 不需要 Bearer（此时 token 尚未注册）；由 RelayServer.pair_handler 裁决，独立限速。
PAIR_PATH = "/v1/relay/pair"

# pull 超时后额外保留待取请求的秒数；client 据此用短轮询把空闲期请求的延迟压到 ~0.1s
LINGER_SECONDS = 0.4
# 网络错误的重连退避序列（秒）
BACKOFF_SECONDS = (2.0, 5.0, 15.0)
# 配对窗口内（Host 尚未注册 Runner 侧生成的 token）遇到 403 的重试间隔（秒）
PAIRING_RETRY_SECONDS = 1.0
# 等待切片时长（秒）；见 RelayServer.take_request 的说明
WAIT_SLICE = 0.05

# hop-by-hop 头 + 由 http.client 自行管理的头：中继两侧都不应透传
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "host",
        "expect",
    }
)


class RelayError(Exception):
    """中继协议/配置错误。消息不含 token 与 body 内容。"""


class RelayFrameTooLarge(RelayError):
    """单帧超过 ``MAX_FRAME_BYTES``（服务端据此回 413）。"""


def _b64_encode(raw: bytes) -> str:
    """原始字节 → base64 文本；超限抛 RelayError。"""
    if len(raw) > MAX_FRAME_BYTES:
        raise RelayFrameTooLarge(
            "frame too large: exceeds %d bytes" % MAX_FRAME_BYTES)
    return base64.b64encode(raw).decode("ascii")


def _b64_decode(text: Any) -> bytes:
    """base64 文本 → 原始字节；类型错误/非法 base64/超限抛 RelayError。"""
    if not isinstance(text, str):
        raise RelayError("body_b64 must be a string")
    if len(text) > (MAX_FRAME_BYTES // 3 + 1) * 4:
        raise RelayFrameTooLarge("frame too large: exceeds %d bytes" % MAX_FRAME_BYTES)
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise RelayError("invalid base64 body: %s" % type(exc).__name__) from None
    if len(raw) > MAX_FRAME_BYTES:
        raise RelayFrameTooLarge(
            "frame too large: exceeds %d bytes" % MAX_FRAME_BYTES)
    return raw


def _normalize_headers(headers: Any) -> Dict[str, str]:
    """把 {name: value|list} 规整成 {name: value}，丢弃 hop-by-hop 与非法项。"""
    out: Dict[str, str] = {}
    if not isinstance(headers, dict):
        return out
    for name, value in headers.items():
        if not isinstance(name, str) or not name or any(c in name for c in "\r\n:"):
            continue
        if name.lower() in HOP_BY_HOP_HEADERS:
            continue
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ""
        if not isinstance(value, str) or "\r" in value or "\n" in value:
            continue
        out[name] = value
    return out


_METHOD_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def _check_method(method: Any) -> str:
    """校验 HTTP 方法名（大写字母），否则抛 RelayError —— 防止把 CRLF 拼进请求行。"""
    if not isinstance(method, str) or not method.isascii():
        raise RelayError("invalid method")
    up = method.upper()
    if not up or not set(up) <= _METHOD_CHARS:
        raise RelayError("invalid method")
    return up


def _read_exact(handler: BaseHTTPRequestHandler, length: int) -> bytes:
    """读取 Content-Length 指定的全部字节（read(n) 可能短读，必须循环）。"""
    chunks: List[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = handler.rfile.read(min(remaining, 1 << 20))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class _RelayHandler(BaseHTTPRequestHandler):
    """RelayServer 的共享 handler；server 实例上挂 relay（RelayServer）与 role 标记。"""

    protocol_version = "HTTP/1.1"
    server_version = "gha-relay/1"
    sys_version = ""

    # -- 基础设施 ---------------------------------------------------------

    def log_message(self, fmt: str, *args: Any) -> None:
        """静默默认访问日志（防止 URL/头进日志；token 在头里，绝不外泄）。"""
        return

    def log_error(self, fmt: str, *args: Any) -> None:
        return

    def _relay(self) -> "RelayServer":
        return self.server.relay  # type: ignore[attr-defined]

    def _role(self) -> str:
        return self.server.relay_role  # type: ignore[attr-defined]

    def _read_body(self) -> Optional[bytes]:
        """读取请求体；超限/长度非法时发送错误并返回 None。"""
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(400, {"error": "bad content-length"})
            return None
        if length < 0 or length > MAX_FRAME_BYTES * 2:
            self._send_json(413, {"error": "frame too large"})
            return None
        return _read_exact(self, length)

    def _send_bytes(
        self, status: int, body: bytes, content_type: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
        self._send_bytes(status, json.dumps(obj).encode("utf-8"), "application/json")

    def _authorized(self) -> bool:
        """Bearer 鉴权；失败时发 403 并返回 False（fail-closed）。"""
        if self._relay().check_auth(self.headers.get("Authorization", "")):
            return True
        self._send_json(403, {"error": "forbidden"})
        return False

    # -- 路由 -------------------------------------------------------------

    def handle_one_request(self) -> None:
        """连接在等待期间被对端关掉（客户端超时/断线）时静默收尾。"""
        try:
            super().handle_one_request()
        except (ConnectionError, BrokenPipeError):
            self.close_connection = True

    def _dispatch(self) -> None:
        role = self._role()
        if role == "public":
            self._dispatch_public()
        else:
            self._dispatch_local()

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 协议
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch()

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch()

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch()

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch()

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._dispatch()

    def _dispatch_public(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == PULL_PATH:
            if self.command != "GET":
                self._send_json(405, {"error": "method not allowed"})
                return
            if not self._authorized():
                return
            self._serve_pull()
            return
        if path == RESP_PATH:
            if self.command != "POST":
                self._send_json(405, {"error": "method not allowed"})
                return
            if not self._authorized():
                return
            self._serve_resp()
            return
        if path == PAIR_PATH:
            if self.command != "POST":
                self._send_json(405, {"error": "method not allowed"})
                return
            self._serve_pair()
            return
        if path == relay_ws.WS_UP_PATH:
            if self.command != "POST":
                self._send_json(405, {"error": "method not allowed"})
                return
            if not self._authorized():
                return
            self._serve_ws_up()
            return
        self._send_json(404, {"error": "not found"})

    def _serve_pair(self) -> None:
        """OIDC 配对入口：不要求 Bearer（token 尚未注册），由 pair_handler 裁决。"""
        relay = self._relay()
        handler = relay.pair_handler
        if handler is None:
            self._send_json(404, {"error": "not found"})
            return
        if not relay._pair_allowed():
            self._send_json(429, {"error": "rate limited"})
            return
        raw = self._read_body()
        if raw is None:
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(400, {"error": "invalid json"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "invalid payload"})
            return
        try:
            status, resp = handler(payload)
        except Exception:  # noqa: BLE001 - 裁决异常一律 fail-closed，不回显细节
            self._send_json(403, {"error": "forbidden"})
            return
        self._send_json(int(status), resp if isinstance(resp, dict) else {})

    def _serve_pull(self) -> None:
        relay = self._relay()
        frame = relay.take_request(relay._poll_timeout)
        if frame is None:
            self._send_bytes(204, b"")
            return
        self._send_json(200, frame)

    def _serve_resp(self) -> None:
        relay = self._relay()
        raw = self._read_body()
        if raw is None:
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(400, {"error": "invalid json"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "invalid payload"})
            return
        try:
            status = int(payload.get("status"))
        except (TypeError, ValueError):
            self._send_json(400, {"error": "invalid status"})
            return
        try:
            body = _b64_decode(payload.get("body_b64", ""))
        except RelayFrameTooLarge as exc:
            self._send_json(413, {"error": str(exc)})
            return
        except RelayError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        headers = _normalize_headers(payload.get("headers"))
        if relay.complete_request(payload.get("id"), status, headers, body):
            self._send_json(200, {"ok": True})
        else:
            self._send_json(404, {"error": "unknown or expired id"})

    def _dispatch_local(self) -> None:
        relay = self._relay()
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/v1/live/") \
                and (self.headers.get("Upgrade") or "").lower() == "websocket":
            self._serve_ws_local()
            return
        raw = self._read_body()
        if raw is None:
            return
        try:
            frame_id = relay.submit_request(
                method=self.command,
                path=self.path,
                headers=dict(self.headers.items()),
                body=raw,
            )
        except RelayFrameTooLarge as exc:
            self._send_json(413, {"error": str(exc)})
            return
        except RelayError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        result = relay.wait_response(frame_id)
        if result is None:
            relay.abandon_request(frame_id)
            self._send_json(504, {"error": "relay timeout"})
            return
        status, headers, body = result
        self._send_bytes(status, body, None, headers)

    # -- WebSocket 桥（Host 侧终止人工浏览器 WS） -------------------------

    def _serve_ws_local(self) -> None:
        relay = self._relay()
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            self._send_json(400, {"error": "missing Sec-WebSocket-Key"})
            return
        sock = self.request
        protocol = (self.headers.get("Sec-WebSocket-Protocol") or "").split(",")[0].strip()
        try:
            sock.sendall(relay_ws.ws_handshake_response(key, protocol or None))
        except OSError:
            return
        sid = secrets.token_hex(16)
        session = relay.ws_open(sid, self.path, dict(self.headers.items()))
        if session is None:
            try:
                sock.sendall(relay_ws.ws_encode(relay_ws.OP_CLOSE, b""))
                sock.close()
            except OSError:
                pass
            return
        writer = threading.Thread(
            target=relay_ws.host_writer_loop, args=(session, sock),
            name="gha-ws-host-" + sid[:8], daemon=True)
        writer.start()
        try:
            while not session.closed:
                item = relay_ws.ws_read(sock)
                if item is None:
                    break
                opcode, payload = item
                if opcode == relay_ws.OP_CLOSE:
                    relay.ws_down(sid, opcode, payload)
                    break
                if not relay.ws_down(sid, opcode, payload):
                    break
        finally:
            relay.ws_close(sid)
            writer.join(timeout=2.0)
            self.close_connection = True

    def _serve_ws_up(self) -> None:
        relay = self._relay()
        raw = self._read_body()
        if raw is None:
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
            sid = payload["sid"]
            opcode = int(payload.get("opcode", relay_ws.OP_BIN))
            data = _b64_decode(payload.get("payload_b64", ""))
        except (UnicodeDecodeError, ValueError, KeyError, TypeError, RelayError):
            self._send_json(400, {"error": "invalid ws-up payload"})
            return
        if not relay.ws_up(sid, opcode, data, bool(payload.get("close"))):
            self._send_json(404, {"error": "unknown ws session"})
            return
        self._send_json(200, {"ok": True})


class _BoundServer(ThreadingHTTPServer):
    """把 RelayServer 与 role 挂到 HTTPServer 实例上，供 handler 取用。"""

    daemon_threads = True
    allow_reuse_address = True

    serving = False  # 仅当 serve_forever 线程已启动时置真，stop() 据此决定是否 shutdown()

    def __init__(self, addr: Tuple[str, int], relay: "RelayServer", role: str):
        self.relay = relay
        self.relay_role = role
        super().__init__(addr, _RelayHandler)


class RelayServer:
    """Host 侧中继：public 端口（cloudflared 指向）+ local 端口（本机调用方）。

    ``public_port`` / ``local_port`` 传 0 时由系统分配，绑定后从 ``public_port`` /
    ``local_port`` 属性读取实际端口。``host`` 默认为 127.0.0.1：cloudflared 在本机
    转发，public 端口也不需要对外绑定。
    """

    def __init__(
        self,
        token: Optional[str] = None,
        public_port: int = 0,
        local_port: int = 0,
        host: str = "127.0.0.1",
        *,
        poll_timeout: float = 90.0,
        response_timeout: float = 120.0,
        pair_handler: Optional[Any] = None,
        pair_rate_limit: int = 30,
        pair_rate_window: float = 60.0,
    ):
        # ``None`` = 「凭据待注册」：Host 侧还没拿到 Runner 生成的 token（路线 1
        # OIDC 配对请求体回传）。未注册期间 check_auth 一律
        # fail-closed（403），凭据只经 set_token() 写入一次。空串仍然拒绝：那是
        # 调用方把 token 弄丢了，不是「还没注册」。
        if token is not None and (not isinstance(token, str) or not token.strip()):
            raise RelayError("token must be a non-empty string (or None to defer)")
        self._token: Optional[str] = token
        self._host = host
        self._poll_timeout = float(poll_timeout)
        self._response_timeout = float(response_timeout)

        self._cond = threading.Condition()
        self._pending: "collections.deque[Dict[str, Any]]" = collections.deque()
        self._inflight: Dict[
            str, Tuple[Optional[int], Optional[Dict[str, str]], Optional[bytes], Optional[float]]
        ] = {}
        self._next_id = 1
        self._closed = False

        self._public_server: Optional[_BoundServer] = None
        self._local_server: Optional[_BoundServer] = None
        self._threads: List[threading.Thread] = []
        self._requested_public_port = int(public_port)
        self._requested_local_port = int(local_port)
        # OIDC 配对（路线 1）：pair_handler(outer_dict) -> (status, resp_dict)；None = 关闭配对。
        # 独立限速（每窗口最多 pair_rate_limit 次），防止伪造配对灌爆裁决/验签。
        self.pair_handler = pair_handler
        self._pair_rate_limit = max(1, int(pair_rate_limit))
        self._pair_rate_window = max(1.0, float(pair_rate_window))
        self._pair_lock = threading.Lock()
        self._pair_hits: "collections.deque[float]" = collections.deque()
        # WebSocket 桥会话（sid → HostWsSession）：只在本机 local 口创建，
        # 上行帧经 ws-up（Bearer + run 绑定）回投，绝不进任何公开面。
        self._ws_lock = threading.Lock()
        self._ws_sessions: Dict[str, relay_ws.HostWsSession] = {}

    # -- 生命周期 ---------------------------------------------------------

    def start(self) -> None:
        """绑定两个端口并启动服务线程；已启动时为空操作。"""
        with self._cond:
            if self._public_server is not None:
                return
        public = _BoundServer((self._host, self._requested_public_port), self, "public")
        try:
            local = _BoundServer((self._host, self._requested_local_port), self, "local")
        except OSError:
            public.server_close()
            raise
        self._public_server = public
        self._local_server = local
        for srv, name in ((public, "gha-relay-public"), (local, "gha-relay-local")):
            # serve_forever(poll_interval) 的 poll_interval 是位置参数（不是关键字）
            t = threading.Thread(target=srv.serve_forever, args=(0.05,),
                                 name=name, daemon=True)
            t.start()
            srv.serving = True
            self._threads.append(t)
        time.sleep(0.1)
        if not all(t.is_alive() for t in self._threads):
            # 线程一开始就死意味着端口虽绑上、却没人服务连接：此时必须 fail-closed
            self.stop()
            raise RelayError("relay serve threads failed to start")

    def stop(self) -> None:
        """关闭两个 server 并唤醒所有等待者；可重复调用。"""
        with self._cond:
            self._closed = True
            self._pending.clear()
            self._inflight.clear()
            self._cond.notify_all()
        with self._ws_lock:
            sessions = list(self._ws_sessions.values())
            self._ws_sessions.clear()
        for session in sessions:
            session.close()
        for srv in (self._public_server, self._local_server):
            if srv is not None:
                # serve_forever 没跑过时 shutdown() 会永久阻塞（它在等 __is_shut_down 事件）
                if srv.serving:
                    srv.shutdown()
                srv.server_close()
        for t in self._threads:
            t.join(timeout=5.0)
        self._threads.clear()
        self._public_server = None
        self._local_server = None

    @property
    def public_port(self) -> int:
        """public 端口实际值（未启动时抛 RelayError）。"""
        if self._public_server is None:
            raise RelayError("relay server not started")
        return int(self._public_server.server_address[1])

    @property
    def local_port(self) -> int:
        """local 端口实际值（未启动时抛 RelayError）。"""
        if self._local_server is None:
            raise RelayError("relay server not started")
        return int(self._local_server.server_address[1])

    @property
    def local_url(self) -> str:
        """local 端口基址，InteractiveClient/StateClient 直接指向它。"""
        return "http://%s:%d" % (self._host, self.local_port)

    # -- 内部原语 ---------------------------------------------------------

    @property
    def token(self) -> Optional[str]:
        """当前已注册的中继凭据；``None`` 表示还没注册（一切请求 403）。"""
        return self._token

    def set_token(self, token: str) -> None:
        """注册中继凭据（Host 从 Runner 回传的密文里解出后调用）。

        只允许写一次：已注册且值不同即 ``RelayError``，避免中途被换成别人的凭据；
        同值重复调用是空操作（resolve_gateway 可能被重复触发）。
        """
        if not isinstance(token, str) or not token.strip():
            raise RelayError("relay token must be a non-empty string")
        with self._cond:
            current = self._token
            if current is not None and not hmac.compare_digest(current.encode("utf-8"),
                                                               token.encode("utf-8")):
                raise RelayError("relay token already registered with a different value")
            self._token = token

    def check_auth(self, authorization: Optional[str]) -> bool:
        """校验 ``Bearer <token>``；常量时间比较，任何异常都视为不通过。

        凭据未注册（``token is None``）时一律不通过：fail-closed，不给「先到先得」
        留任何窗口。
        """
        try:
            if self._token is None or not isinstance(authorization, str):
                return False
            scheme, _, value = authorization.partition(" ")
            if scheme.lower() != "bearer" or not value:
                return False
            return hmac.compare_digest(value.strip().encode("utf-8"),
                                       self._token.encode("utf-8"))
        except Exception:  # noqa: BLE001 - fail-closed
            return False

    def _pair_allowed(self) -> bool:
        """配对端点限速：滑动窗口内超过上限即拒（429）。"""
        now = time.monotonic()
        with self._pair_lock:
            while self._pair_hits and now - self._pair_hits[0] >= self._pair_rate_window:
                self._pair_hits.popleft()
            if len(self._pair_hits) >= self._pair_rate_limit:
                return False
            self._pair_hits.append(now)
            return True

    def take_request(self, timeout: float,
                     linger: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Runner 侧 pull：取队首请求帧；到期（``timeout`` + 保留窗口）/停止返回 None。

        ``linger``（默认 ``LINGER_SECONDS``）是超时后的保留窗口：空闲时被拉走的帧
        在窗口内仍可被下一次 pull 取到，不必等 client 下一轮长轮询。

        等待按 ``WAIT_SLICE`` 切片，并统一用 “现在 - 起点 >= 总时长” 判到期：
        一次 ``Condition.wait`` 直接睡到绝对时刻，在本机能多睡出整个 linger（实测
        ``timeout + linger + linger``），切片后到期误差在 ~5ms 内，几乎没有空转成本。"""
        limit = max(0.0, float(timeout))
        grace = LINGER_SECONDS if linger is None else max(0.0, float(linger))
        hard_limit = limit + grace
        start = time.monotonic()
        with self._cond:
            while True:
                if self._closed:
                    return None
                if self._pending:
                    frame = self._pending.popleft()
                    frame["linger_expires"] = start + limit
                    return frame
                elapsed = time.monotonic() - start
                remaining = hard_limit - elapsed
                if remaining <= 0:
                    return None
                if elapsed < limit:
                    remaining = min(remaining, limit - elapsed)
                self._cond.wait(min(WAIT_SLICE, remaining))

    def submit_request(
        self, method: str, path: str, headers: Dict[str, str], body: bytes
    ) -> str:
        """local 侧：把请求入队，返回 frame id（调用方随后 wait_response）。"""
        if not isinstance(path, str) or not path.startswith("/") \
                or any(c in path for c in "\r\n \t"):
            raise RelayError("path must be an absolute request target")
        if not isinstance(body, (bytes, bytearray)):
            raise RelayError("body must be bytes")
        verb = _check_method(method)
        frame_body = _b64_encode(bytes(body))
        with self._cond:
            if self._closed:
                raise RelayError("relay server stopped")
            frame_id = str(self._next_id)
            self._next_id += 1
            frame = {
                "id": frame_id,
                "method": verb,
                "path": path,
                "headers": _normalize_headers(headers),
                "body_b64": frame_body,
            }
            self._inflight[frame_id] = (None, None, None, None)
            self._pending.append(frame)
            self._cond.notify_all()
            return frame_id

    def wait_response(
        self, frame_id: str, timeout: Optional[float] = None
    ) -> Optional[Tuple[int, Dict[str, str], bytes]]:
        """local 侧：等待 Runner 回投；超时/停止/帧已被拉走且过期都返回 None。

        被 pull 拉走的帧以其 ``linger_expires`` 为最终期限：过期后没人再等它，
        直接丢弃，既不占用 local 线程也不滞留 inflight。"""
        limit = self._response_timeout if timeout is None else float(timeout)
        start = time.monotonic()
        cap = start + max(0.0, limit)
        with self._cond:
            while True:
                entry = self._inflight.get(frame_id)
                if entry is None:
                    return None
                status, headers, body, linger_expires = entry
                if status is not None:
                    self._inflight.pop(frame_id, None)
                    return status, headers or {}, body or b""
                now = time.monotonic()
                hard = cap if linger_expires is None else min(cap, linger_expires)
                # 与 take_request 同口径：用 “现在 - 上限 >= 0” 判断，避免浮点相减判 0 失效
                if now - hard >= 0 or self._closed:
                    self._inflight.pop(frame_id, None)
                    self._pending = collections.deque(
                        f for f in self._pending if f.get("id") != frame_id)
                    return None
                self._cond.wait(min(WAIT_SLICE, hard - now))

    def complete_request(
        self, frame_id: Any, status: int, headers: Dict[str, str], body: bytes
    ) -> bool:
        """Runner 侧 resp：按 id 匹配等待中的请求；未知/已过期返回 False。"""
        if not isinstance(frame_id, str):
            return False
        with self._cond:
            entry = self._inflight.get(frame_id)
            if entry is None:
                return False
            self._pending = collections.deque(f for f in self._pending if f.get("id") != frame_id)
            self._inflight[frame_id] = (int(status), headers, body, entry[3])
            self._cond.notify_all()
            return True

    def abandon_request(self, frame_id: str) -> None:
        """local 调用方等待结束（含超时）后丢弃该帧，防止队列/字典增长。"""
        with self._cond:
            self._inflight.pop(frame_id, None)
            self._pending = collections.deque(f for f in self._pending if f.get("id") != frame_id)

    # -- WebSocket 桥会话 -------------------------------------------------

    def ws_open(self, sid: str, target: str,
                headers: Dict[str, str]) -> Optional[relay_ws.HostWsSession]:
        """local 口：登记一条人工 WS 会话，并让 Runner 桥接建上游 WS。

        open 帧的 body 只带目标 path 与浏览器 Cookie（供 Gateway 鉴权），经私有
        中继搬运；Runner 回 202 才算建链成功，其余一律 fail-closed 返回 None。
        """
        session = relay_ws.HostWsSession(sid, target, headers)
        with self._ws_lock:
            if self._closed:
                return None
            self._ws_sessions[sid] = session
        spec = json.dumps({
            "target": target,
            "headers": {k: v for k, v in headers.items()
                        if k.lower() in ("cookie",)},
        }).encode("utf-8")
        try:
            frame_id = self.submit_request(
                method="POST", path=relay_ws.WS_PREFIX + "/" + sid + "/open",
                headers={"Content-Type": "application/json"}, body=spec)
        except RelayError:
            self.ws_close(sid)
            return None
        result = self.wait_response(frame_id, timeout=25.0)
        if result is None or result[0] != 202:
            if result is None:
                self.abandon_request(frame_id)
            self.ws_close(sid)
            return None
        return session

    def ws_down(self, sid: str, opcode: int, payload: bytes) -> bool:
        """浏览器→Runner 一帧：入队并等 Runner 202 确认，保证帧序。"""
        with self._ws_lock:
            session = self._ws_sessions.get(sid)
        if session is None or session.closed:
            return False
        try:
            frame_id = self.submit_request(
                method="POST", path=relay_ws.WS_PREFIX + "/" + sid + "/down",
                headers={"x-gha-ws-opcode": str(opcode)}, body=payload)
        except RelayError:
            return False
        result = self.wait_response(frame_id, timeout=20.0)
        if result is None:
            self.abandon_request(frame_id)
            return False
        return result[0] == 202

    def ws_up(self, sid: str, opcode: int, payload: bytes, close: bool) -> bool:
        """Runner→浏览器一帧（public 口 ws-up，已鉴权）：入上行队列。"""
        with self._ws_lock:
            session = self._ws_sessions.get(sid)
        if session is None:
            return False
        session.push(opcode, payload)
        if close:
            session.close()
        return True

    def ws_close(self, sid: str) -> None:
        """local 侧结束会话：通知 Runner 关上游，并唤醒写线程退出。"""
        with self._ws_lock:
            session = self._ws_sessions.pop(sid, None)
        if session is None:
            return
        if not session.closed:
            try:
                frame_id = self.submit_request(
                    method="POST", path=relay_ws.WS_PREFIX + "/" + sid + "/down",
                    headers={"x-gha-ws-opcode": str(relay_ws.OP_CLOSE)}, body=b"")
            except RelayError:
                frame_id = None
            if frame_id is not None:
                # 后台等 Runner 的 202 确认并回收 inflight，不拖慢本机关闭。
                def _reap(fid: str = frame_id) -> None:
                    if self.wait_response(fid, timeout=10.0) is None:
                        self.abandon_request(fid)
                threading.Thread(target=_reap, name="gha-ws-reap", daemon=True).start()
        session.close()


class RelayClient:
    """Runner 侧中继客户端：长轮询 pull → 转发本地 gateway → resp 回投。

    ``relay_endpoint`` 是 quick tunnel 的基址（如 ``https://xxx.trycloudflare.com``，
    不含 ``/v1/relay`` 后缀，也允许带 ``http://`` 的本地地址用于测试）。
    """

    def __init__(
        self,
        relay_endpoint: str,
        token: str,
        gateway_url: str = "http://127.0.0.1:8765",
        *,
        pairing_timeout: float = 0.0,
    ):
        if not isinstance(token, str) or not token.strip():
            raise RelayError("token must be a non-empty string")
        if not isinstance(relay_endpoint, str):
            raise RelayError("relay_endpoint must be an http(s) URL")
        parsed = urllib.parse.urlsplit(relay_endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise RelayError("relay_endpoint must be an http(s) URL")
        gparsed = urllib.parse.urlsplit(gateway_url if isinstance(gateway_url, str) else "")
        if gparsed.scheme not in ("http", "https") or not gparsed.hostname:
            raise RelayError("gateway_url must be an http(s) URL")
        self._token = token
        # 路线 1：token 由 Runner 侧生成，经 OIDC 配对请求体交给 Host，Host 侧中继起得比
        # Runner 早、注册凭据可能晚几秒到。配对窗口内 403 只退避重试，不当成
        # 「凭据被拒」的硬失败；默认 0 = 保持原有「403 立即抛」的严格语义。
        try:
            self._pairing_timeout = max(0.0, float(pairing_timeout))
        except (TypeError, ValueError):
            raise RelayError("pairing_timeout must be a number") from None
        self._scheme = parsed.scheme
        self._relay_host = parsed.hostname or ""
        self._relay_port = parsed.port
        self._relay_prefix = parsed.path.rstrip("/")
        self._gateway_host = gparsed.hostname or ""
        self._gateway_port = gparsed.port
        self._gateway_scheme = gparsed.scheme

        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._thread_lock = threading.Lock()
        self._ws_bridge_obj: Optional[relay_ws.RunnerWsBridge] = None
        self.last_poll_error: Optional[str] = None
        self.polls = 0
        self.timeouts = 0
        self.forwarded = 0

    # -- 生命周期 ---------------------------------------------------------

    def run_forever(self, stop_event: Optional[threading.Event] = None,
                    poll_timeout: float = 90.0) -> None:
        """阻塞式主循环。403 抛 RelayError（配对窗口内除外）；网络错误有界退避；stop 置位干净退出。"""
        stop = stop_event if stop_event is not None else self._stop
        attempt = 0
        pairing_deadline = (time.monotonic() + self._pairing_timeout
                            if self._pairing_timeout > 0 else None)
        while not stop.is_set():
            try:
                did_work = self._poll_once(poll_timeout, stop)
                attempt = 0
                if not did_work:
                    time.sleep(0.02)  # 204：立刻进入下一轮，只留一点喘息给停止信号
            except _RelayForbidden:
                if pairing_deadline is None or time.monotonic() >= pairing_deadline:
                    raise RelayError("relay rejected credentials (403)") from None
                # Host 中继还没注册本 token（Runner 侧生成 + 密文回传的时序差）：
                # 配对窗口内按 1s 退避重试，不把时序差误判成凭据错误。
                self.last_poll_error = "forbidden (awaiting host pairing)"
                self._backoff(PAIRING_RETRY_SECONDS, stop)
            except _RelayServerDown as exc:
                self.last_poll_error = "server down: %d" % exc.status
                self._backoff(BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)], stop)
                attempt += 1
            except (OSError, http.client.HTTPException) as exc:
                # 只记异常类型：异常文本可能带 URL，token 在头里不会出现，但不冒险
                self.last_poll_error = type(exc).__name__
                self._backoff(BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)], stop)
                attempt += 1

    def _backoff(self, delay: float, stop: threading.Event) -> None:
        """固定退避；``stop`` 置位后立即返回。"""
        stop.wait(delay)

    def start_background(self, poll_timeout: float = 90.0) -> threading.Thread:
        """在新线程跑 run_forever；已启动时返回现有线程。"""
        with self._thread_lock:
            if self._thread is not None and self._thread.is_alive():
                return self._thread
            self._stop.clear()
            t = threading.Thread(target=self.run_forever, kwargs={"poll_timeout": poll_timeout},
                                 name="gha-relay-client", daemon=True)
            self._thread = t
            t.start()
            return t

    def stop(self) -> None:
        """置位停止信号并等待线程退出（最多 5s）。"""
        self._stop.set()
        bridge = self._ws_bridge_obj
        if bridge is not None:
            bridge.stop()
        t = self._thread
        if t is not None:
            t.join(timeout=5.0)

    @property
    def is_running(self) -> bool:
        t = self._thread
        return t is not None and t.is_alive()

    # -- 单轮 -------------------------------------------------------------

    def _poll_once(self, poll_timeout: float, stop: threading.Event) -> bool:
        """执行一轮 pull→forward→resp。返回 True 表示本轮处理了请求。

        空闲期请求的延迟由 server 的 linger 窗口压低（见 ``RelayServer.take_request``），
        client 这边不需要短轮询。"""
        status, raw = self._relay_request(
            "GET", PULL_PATH, timeout=float(poll_timeout) + 15.0
        )
        self.polls += 1
        if status == 403:
            raise _RelayForbidden()
        if status in (500, 502, 503, 504):
            # 中继在线但后端不可用（例如 server 刚重启、正在退避）：按网络错误处理
            raise _RelayServerDown(status)
        if status == 204:
            self.timeouts += 1
            return False
        if status != 200:
            raise http.client.HTTPException("pull status %d" % status)
        try:
            frame = json.loads(raw.decode("utf-8"))
            if not isinstance(frame, dict):
                raise ValueError("frame is not an object")
            frame_id = frame["id"]
            method = _check_method(frame["method"])
            path = frame["path"]
            if not isinstance(frame_id, str) or not isinstance(path, str) \
                    or not path.startswith("/"):
                raise ValueError("bad frame")
            body = _b64_decode(frame.get("body_b64", ""))
        except (ValueError, KeyError, TypeError, RelayError) as exc:
            # 帧非法：当作这一轮的网络错误处理（进入退避重连），不打断主循环
            raise http.client.HTTPException("malformed frame: %s" % type(exc).__name__) from None

        if path.startswith(relay_ws.WS_PREFIX):
            resp = self._ws_bridge().handle(path, frame.get("headers"), body)
        else:
            resp = self._forward_to_gateway(method, path, frame.get("headers"), body)
        if stop.is_set():
            # 已要求停止：不再回投，local 调用方会在其超时后得到 504
            return True
        payload = {
            "id": frame_id,
            "status": resp[0],
            "headers": resp[1],
            "body_b64": _b64_encode(resp[2]),
        }
        data = json.dumps(payload).encode("utf-8")
        # 计数放在回投之前：回投 200 时计数已可见，便于调用方/测试据此判断进度
        self.forwarded += 1
        st, _ = self._relay_request("POST", RESP_PATH, body=data,
                                    timeout=float(poll_timeout) + 15.0)
        if st == 403:
            raise _RelayForbidden()
        return True

    def _ws_bridge(self) -> relay_ws.RunnerWsBridge:
        """懒建 WS 桥：relay 基址与 pull/resp 同口径（含 path 前缀）。"""
        with self._thread_lock:
            if self._ws_bridge_obj is None:
                port = self._relay_port or (443 if self._scheme == "https" else 80)
                base = "%s://%s:%d%s" % (self._scheme, self._relay_host, port,
                                         self._relay_prefix)
                gateway = "%s://%s:%d" % (self._gateway_scheme, self._gateway_host,
                                          self._gateway_port or 8765)
                self._ws_bridge_obj = relay_ws.RunnerWsBridge(base, self._token, gateway)
            return self._ws_bridge_obj

    def _forward_to_gateway(self, method: str, path: str,
                            headers: Any, body: bytes) -> Tuple[int, Dict[str, str], bytes]:
        """把中继来的请求转给本地 gateway；失败合成 502，而不是打断主循环。"""
        fwd_headers = _normalize_headers(headers)
        conn_cls = (http.client.HTTPSConnection if self._gateway_scheme == "https"
                    else http.client.HTTPConnection)
        try:
            conn = conn_cls(self._gateway_host, self._gateway_port, timeout=GATEWAY_TIMEOUT)
            try:
                conn.request(method.upper(), path, body=body or None, headers=fwd_headers)
                r = conn.getresponse()
                rbody = r.read()
                rheaders: Dict[str, str] = {}
                for name, value in r.getheaders():
                    if name.lower() in HOP_BY_HOP_HEADERS:
                        continue
                    rheaders[name] = value
                return int(r.status), rheaders, rbody
            finally:
                conn.close()
        except (OSError, http.client.HTTPException) as exc:
            msg = json.dumps({"error": "gateway unreachable", "kind": type(exc).__name__})
            return 502, {"Content-Type": "application/json"}, msg.encode("utf-8")

    def _relay_request(
        self, method: str, path: str, body: Optional[bytes] = None, timeout: float = 105.0
    ) -> Tuple[int, bytes]:
        """对 relay_endpoint 发一次 HTTP 请求，返回 (status, body)。"""
        conn_cls = http.client.HTTPSConnection if self._scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(self._relay_host, self._relay_port, timeout=timeout)
        try:
            headers = {
                "Authorization": "Bearer " + self._token,
                "Accept": "application/json",
            }
            if body is not None:
                headers["Content-Type"] = "application/json"
            conn.request(method, self._relay_prefix + path, body=body, headers=headers)
            r = conn.getresponse()
            return int(r.status), r.read()
        finally:
            conn.close()


class _RelayForbidden(Exception):
    """内部信号：relay 返回 403，主循环据此升级为致命 RelayError。"""


class _RelayServerDown(Exception):
    """内部信号：relay 返回 5xx（后端不可用），按非致命网络错误退避重连。"""

    def __init__(self, status: int):
        super().__init__(status)
        self.status = status
