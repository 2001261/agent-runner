"""relay 的 WebSocket 桥接（2.0 Desktop/Browser Handoff 经路线 1 中继）。

relay 主协议是 HTTP 请求/响应帧中继，``upgrade`` 属 hop-by-hop 头被剥掉，noVNC /
Canvas 画面流（WebSocket）原本过不去。本模块在不新增任何公开面、不新增第三方
服务的前提下补一条双向桥：

* Host 侧（``RelayServer`` local 口）终止人工浏览器的 WebSocket：
  - 下行（浏览器→Runner）：每帧作为一个普通中继请求入队（path 前缀
    ``/__gha_ws__/<sid>/down``），Runner 拉走即回 202，帧序由「逐帧等 resp」保证；
  - 上行（Runner→浏览器）：Runner 主动 POST ``/v1/relay/ws-up``（Bearer relay_token，
    与 pull/resp 同鉴权同 run 绑定），Host 写回浏览器 WS。
* Runner 侧（``RelayClient``）把 ``/__gha_ws__/`` 前缀的帧交给 ``RunnerWsBridge``，
  由它对本机 Gateway 的 ``/v1/live/*`` 建真实 WebSocket（携带浏览器原始 Cookie /
  目标路径），Gateway 鉴权与状态机口径完全不变。

会话凭据只有 sid（随机 128bit）+ 已配对的 relay_token；ticket/cookie 只在中继
私有 TLS 请求体里搬运，绝不进日志、comment、Check Run 或任何公开面。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import struct
import threading
from typing import Any, Dict, Optional, Tuple

WS_PREFIX = "/__gha_ws__"
WS_UP_PATH = "/v1/relay/ws-up"
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BIN = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


def ws_accept_key(key: str) -> str:
    digest = hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def ws_handshake_response(key: str, protocol: Optional[str] = None) -> bytes:
    lines = [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        "Sec-WebSocket-Accept: " + ws_accept_key(key),
    ]
    if protocol:
        lines.append("Sec-WebSocket-Protocol: " + protocol)
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def ws_encode(opcode: int, payload: bytes) -> bytes:
    """服务端→客户端帧（不掩码）。"""
    head = bytes([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + struct.pack(">H", n)
    else:
        head += bytes([127]) + struct.pack(">Q", n)
    return head + payload


def _recv_exact(sock: Any, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def ws_read(sock: Any) -> Optional[Tuple[int, bytes]]:
    """读一条完整消息（自动合分片、自动回 PONG）；对端关闭/出错返回 None。"""
    frag_opcode: Optional[int] = None
    frag = bytearray()
    while True:
        head = _recv_exact(sock, 2)
        if head is None:
            return None
        fin = bool(head[0] & 0x80)
        opcode = head[0] & 0x0F
        masked = bool(head[1] & 0x80)
        ln = head[1] & 0x7F
        if ln == 126:
            ext = _recv_exact(sock, 2)
            if ext is None:
                return None
            ln = struct.unpack(">H", ext)[0]
        elif ln == 127:
            ext = _recv_exact(sock, 8)
            if ext is None:
                return None
            ln = struct.unpack(">Q", ext)[0]
        if ln > 64 * 1024 * 1024:
            return None
        mask = _recv_exact(sock, 4) if masked else None
        if masked and mask is None:
            return None
        payload = _recv_exact(sock, ln) if ln else b""
        if payload is None:
            return None
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        if opcode == OP_CLOSE:
            return (OP_CLOSE, payload)
        if opcode == OP_PING:
            try:
                sock.sendall(ws_encode(OP_PONG, payload))
            except OSError:
                return None
            continue
        if opcode == OP_PONG:
            continue
        if opcode in (OP_TEXT, OP_BIN):
            if frag_opcode is not None:
                return None  # 未收完又起新数据帧：协议错误
            if fin:
                return (opcode, payload)
            frag_opcode = opcode
            frag = bytearray(payload)
            continue
        if opcode == OP_CONT:
            if frag_opcode is None:
                return None
            frag.extend(payload)
            if fin:
                return (frag_opcode, bytes(frag))
            continue
        return None


class HostWsSession:
    """Host 侧一条人工 WS 会话的上行队列与关闭标记。"""

    def __init__(self, sid: str, target: str, headers: Dict[str, str]):
        self.sid = sid
        self.target = target
        self.headers = headers
        self.closed = False
        self.up: "list[Tuple[int, bytes]]" = []
        self.cond = threading.Condition()

    def push(self, opcode: int, payload: bytes) -> None:
        with self.cond:
            if self.closed:
                return
            self.up.append((opcode, payload))
            self.cond.notify_all()

    def close(self) -> None:
        with self.cond:
            self.closed = True
            self.cond.notify_all()

    def take(self, timeout: float) -> Optional[Tuple[int, bytes]]:
        with self.cond:
            if not self.up and not self.closed:
                self.cond.wait(timeout)
            if self.up:
                return self.up.pop(0)
            return None


def host_writer_loop(session: HostWsSession, sock: Any) -> None:
    """把 Runner 上行帧写回浏览器 WS；会话关闭时发 close 帧后退出。"""
    try:
        while True:
            item = session.take(0.5)
            if item is None:
                if session.closed:
                    break
                continue
            opcode, payload = item
            sock.sendall(ws_encode(opcode, payload))
            if opcode == OP_CLOSE:
                break
    except OSError:
        pass
    finally:
        session.close()
        try:
            sock.close()
        except OSError:
            pass


class _RunnerSession:
    def __init__(self, sid: str, loop: asyncio.AbstractEventLoop):
        self.sid = sid
        self.loop = loop
        self.queue: "Optional[asyncio.Queue[Tuple[int, bytes]]]" = None
        self.ws: Any = None
        self.closed = False
        self.thread: Optional[threading.Thread] = None

    def submit(self, opcode: int, payload: bytes) -> bool:
        if self.closed or self.queue is None:
            return False
        self.loop.call_soon_threadsafe(self.queue.put_nowait, (opcode, payload))
        return True

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            if self.queue is not None:
                self.loop.call_soon_threadsafe(self.queue.put_nowait, (OP_CLOSE, b""))
        except RuntimeError:
            pass


class RunnerWsBridge:
    """Runner 侧：把中继下来的 WS 帧桥接到本机 Gateway 的真实 WebSocket。"""

    def __init__(self, relay_base: str, token: str, gateway_url: str):
        self._relay_base = relay_base.rstrip("/")
        self._token = token
        self._gateway_url = gateway_url.rstrip("/")
        self._sessions: Dict[str, _RunnerSession] = {}
        self._lock = threading.Lock()
        self._stopped = False

    # -- 中继帧入口（RelayClient 拉线程调用，必须立即返回） ----------------

    def handle(self, path: str, headers: Dict[str, str], body: bytes
               ) -> Tuple[int, Dict[str, str], bytes]:
        if self._stopped:
            return (503, {}, b"")
        parts = path.split("/")
        # /__gha_ws__/<sid>/<action>
        if len(parts) != 4 or not parts[2]:
            return (400, {}, b"")
        sid, action = parts[2], parts[3]
        if action == "open":
            return self._open(sid, body)
        if action == "down":
            with self._lock:
                sess = self._sessions.get(sid)
            if sess is None:
                return (404, {}, b"")
            try:
                opcode = int((headers or {}).get("x-gha-ws-opcode", OP_BIN))
            except (TypeError, ValueError):
                opcode = OP_BIN
            if not sess.submit(opcode, body):
                return (410, {}, b"")
            return (202, {}, b"")
        return (404, {}, b"")

    def _open(self, sid: str, body: bytes) -> Tuple[int, Dict[str, str], bytes]:
        try:
            spec = json.loads(body.decode("utf-8"))
            target = spec["target"]
            hdrs = spec.get("headers") or {}
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            return (400, {}, b"")
        if not isinstance(target, str) or not target.startswith("/v1/live/"):
            return (400, {}, b"")
        with self._lock:
            if sid in self._sessions:
                return (409, {}, b"")
            loop = asyncio.new_event_loop()
            sess = _RunnerSession(sid, loop)
            self._sessions[sid] = sess
        ready = threading.Event()
        outcome: Dict[str, Any] = {}

        def runner() -> None:
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(self._session_main(sess, target, hdrs, ready, outcome))
            except Exception:  # noqa: BLE001 - 会话失败只标记，不回显细节
                outcome.setdefault("error", True)
                ready.set()
            finally:
                try:
                    loop.run_until_complete(loop.shutdown_asyncgens())
                except Exception:  # noqa: BLE001
                    pass
                loop.close()
                with self._lock:
                    self._sessions.pop(sid, None)

        t = threading.Thread(target=runner, name="gha-ws-" + sid[:8], daemon=True)
        sess.thread = t
        t.start()
        if not ready.wait(20.0):
            sess.close()
            return (504, {}, b"")
        if outcome.get("error"):
            return (502, {}, b"")
        return (202, {}, b"")

    async def _session_main(self, sess: _RunnerSession, target: str,
                            hdrs: Dict[str, str], ready: threading.Event,
                            outcome: Dict[str, Any]) -> None:
        import aiohttp

        sess.queue = asyncio.Queue()
        url = self._gateway_url + target
        ws_headers: Dict[str, str] = {}
        cookie = hdrs.get("cookie") or hdrs.get("Cookie")
        if cookie:
            ws_headers["Cookie"] = cookie
        # Gateway 同源校验：桥是 Runner 本机客户端，Origin 与 Gateway Host 同源。
        from urllib.parse import urlsplit
        gp = urlsplit(self._gateway_url)
        ws_headers["Origin"] = f"{gp.scheme}://{gp.netloc}"
        async with aiohttp.ClientSession() as http:
            try:
                ws = await http.ws_connect(url, headers=ws_headers, max_msg_size=0)
            except Exception:  # noqa: BLE001
                outcome["error"] = True
                ready.set()
                return
            sess.ws = ws
            ready.set()

            async def writer() -> None:
                while True:
                    opcode, payload = await sess.queue.get()
                    if opcode == OP_CLOSE:
                        await ws.close()
                        return
                    if opcode == OP_TEXT:
                        await ws.send_str(payload.decode("utf-8", "replace"))
                    else:
                        await ws.send_bytes(payload)

            async def reader() -> None:
                async for msg in ws:
                    if msg.type == aiohttp.WSMsgType.BINARY:
                        await self._up(sess.sid, OP_BIN, msg.data)
                    elif msg.type == aiohttp.WSMsgType.TEXT:
                        await self._up(sess.sid, OP_TEXT, msg.data.encode("utf-8"))
                    elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSING,
                                      aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                        break
                await self._up(sess.sid, OP_CLOSE, b"")

            w = asyncio.ensure_future(writer())
            r = asyncio.ensure_future(reader())
            done, pending = await asyncio.wait({w, r}, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            for task in done:
                exc = task.exception()
                if exc is not None:
                    outcome["error"] = True
            sess.closed = True
            if not ws.closed:
                await ws.close()

    async def _up(self, sid: str, opcode: int, payload: bytes) -> None:
        import aiohttp

        body = json.dumps({
            "sid": sid,
            "opcode": opcode,
            "payload_b64": base64.b64encode(payload).decode("ascii"),
            "close": opcode == OP_CLOSE,
        }).encode("utf-8")
        try:
            async with aiohttp.ClientSession() as http:
                async with http.post(
                    self._relay_base + WS_UP_PATH,
                    data=body,
                    headers={"Authorization": "Bearer " + self._token,
                             "Content-Type": "application/json"},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    await resp.read()
        except Exception:  # noqa: BLE001 - 上行失败即结束会话，fail-closed
            with self._lock:
                sess = self._sessions.get(sid)
            if sess is not None:
                sess.close()

    def stop(self) -> None:
        self._stopped = True
        with self._lock:
            sessions = list(self._sessions.values())
        for sess in sessions:
            sess.close()