"""Relay OIDC 配对协议（路线 1）：Runner 向 Host 证明身份并注册中继凭据。

链路（endpoint 由 Host 经**明文**临时 comment 公开——它在 OIDC 模型下非敏感）：

    Runner：生成 relay_token + 临时 X25519 对 → 取 OIDC JWT(aud=gha-relay)
        → 把 {oidc_jwt, relay_token, agent_token, runner_public_key} 密封到 Host 状态公钥
        → POST <endpoint>/v1/relay/pair（外层只带公开的 repository/run_id/run_attempt）
    Host：解密封套 → 验 OIDC 签名与声明 → 核对本次下发的 run → set_token() 绑定一次
        → 回密封到 runner_public_key 的确认封套（双向认证）
    Runner：验确认封套 → 起 RelayClient（token 已在 Host 注册，无 403 窗口）

公开面只有：外层公开字段 + 一条明文 URL comment。**任何敏感值（JWT/token）都在
密封到对端公钥的封套里走私有 TLS 请求体**，不落公开面、不进 workflow input。

安全边界：失败一律抛 ``RelayPairError`` 或返回 4xx，消息只含类别/声明名，绝不回显
JWT/token/endpoint。绑定 write-once：同一 (run_id, run_attempt) 只接受一次配对。
"""

from __future__ import annotations

import base64
import binascii
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Optional, Tuple

from .gh_relay import PAIR_PATH, RelayError
from .state_envelope import (
    EnvelopeError,
    EnvelopeSealer,
    HostKeyPair,
    RecipientConfig,
    decrypt_envelope,
)

__all__ = [
    "RelayPairError",
    "PAIR_PLAINTEXT_SCHEMA",
    "PAIR_ACK_SCHEMA",
    "PAIR_PAYLOAD_VERSION",
    "build_pair_request",
    "open_pair_request",
    "build_pair_ack",
    "open_pair_ack",
    "post_pair",
    "PairingAuthority",
]

PAIR_PLAINTEXT_SCHEMA = "gha-pair/v1"
PAIR_ACK_SCHEMA = "gha-pair-ack/v1"
PAIR_PAYLOAD_VERSION = 1
# 配对请求体上限（封套 + 外层字段）；JWT ~1KB，封套几 KB，远小于此
_MAX_PAIR_BODY = 256 * 1024


class RelayPairError(Exception):
    """配对协议/配置错误。消息不含 JWT/token/endpoint。"""


def _canonical(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode(text: Any) -> bytes:
    if not isinstance(text, str) or not text:
        raise RelayPairError("封套 base64 为空")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise RelayPairError("封套 base64 非法: %s" % type(exc).__name__) from None


def _check_run_fields(repository: Any, run_id: Any, run_attempt: Any) -> Tuple[str, str, str]:
    if not isinstance(repository, str) or repository.count("/") != 1 or not repository.strip():
        raise RelayPairError("repository 形状非法")
    if not isinstance(run_id, str) or not run_id.strip():
        raise RelayPairError("run_id 不能为空")
    if not isinstance(run_attempt, str) or not run_attempt.strip():
        raise RelayPairError("run_attempt 不能为空")
    return repository.strip(), run_id.strip(), run_attempt.strip()


def build_pair_request(repository: str, run_id: str, run_attempt: str, *,
                       oidc_jwt: str, relay_token: str, agent_token: str,
                       runner_pair: HostKeyPair, recipient: RecipientConfig) -> Dict[str, Any]:
    """Runner 侧：构造配对请求（外层公开字段 + 密封到 Host 公钥的内层）。"""
    repo, rid, attempt = _check_run_fields(repository, run_id, run_attempt)
    for name, value in (("oidc_jwt", oidc_jwt), ("relay_token", relay_token),
                        ("agent_token", agent_token)):
        if not isinstance(value, str) or not value.strip():
            raise RelayPairError("%s 不能为空" % name)
    if not recipient.configured:
        raise RelayPairError("未配置 Host 公钥，无法密封配对请求")
    inner = {
        "v": PAIR_PAYLOAD_VERSION,
        "repository": repo,
        "run_id": rid,
        "run_attempt": attempt,
        "oidc_jwt": oidc_jwt,
        "relay_token": relay_token,
        "agent_token": agent_token,
        "runner_public_key": {"key_id": runner_pair.key_id,
                              "public_key": runner_pair.public_b64()},
    }
    try:
        sealer = EnvelopeSealer(recipient.key_id or "", recipient.public_key or "",
                                plaintext_schema=PAIR_PLAINTEXT_SCHEMA)
        sealed = sealer.seal(_canonical(inner))
    except EnvelopeError as exc:
        raise RelayPairError("密封配对请求失败: %s" % type(exc).__name__) from None
    return {"v": PAIR_PAYLOAD_VERSION, "repository": repo, "run_id": rid,
            "run_attempt": attempt, "sealed": _b64encode(sealed)}


def open_pair_request(outer: Any, host_pair: HostKeyPair) -> Dict[str, Any]:
    """Host 侧：解密封套并校验内层形状；返回内层 dict。"""
    if not isinstance(outer, dict) or outer.get("v") != PAIR_PAYLOAD_VERSION:
        raise RelayPairError("配对请求版本不受支持")
    repo, rid, attempt = _check_run_fields(outer.get("repository"), outer.get("run_id"),
                                           outer.get("run_attempt"))
    sealed = _b64decode(outer.get("sealed"))
    if len(sealed) > _MAX_PAIR_BODY:
        raise RelayPairError("配对封套超出长度上限")
    try:
        plain = decrypt_envelope(host_pair, sealed, plaintext_schema=PAIR_PLAINTEXT_SCHEMA)
    except EnvelopeError as exc:
        raise RelayPairError("解封配对请求失败: %s" % type(exc).__name__) from None
    try:
        inner = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RelayPairError("配对明文不是合法 JSON") from None
    if not isinstance(inner, dict) or inner.get("v") != PAIR_PAYLOAD_VERSION:
        raise RelayPairError("配对内层版本不受支持")
    # 内层 run 字段必须与外层一致（防止外层公开字段与密文内容不一致的混淆）
    if (inner.get("repository"), inner.get("run_id"), inner.get("run_attempt")) != (repo, rid, attempt):
        raise RelayPairError("配对内层与外层 run 字段不一致")
    for name in ("oidc_jwt", "relay_token", "agent_token"):
        if not isinstance(inner.get(name), str) or not inner[name].strip():
            raise RelayPairError("配对内层缺少 %s" % name)
    key = inner.get("runner_public_key")
    if not isinstance(key, dict) or not isinstance(key.get("key_id"), str) \
            or not isinstance(key.get("public_key"), str) or not key["key_id"] or not key["public_key"]:
        raise RelayPairError("配对内层 runner_public_key 形状非法")
    return inner


def build_pair_ack(run_id: str, runner_public_key: Dict[str, str]) -> Dict[str, Any]:
    """Host 侧：把确认密封到 Runner 临时公钥（双向认证：只有真 Host 能解出配对内容）。"""
    rid = str(run_id)
    inner = {"v": PAIR_PAYLOAD_VERSION, "run_id": rid, "paired": True}
    try:
        sealer = EnvelopeSealer(runner_public_key["key_id"], runner_public_key["public_key"],
                                plaintext_schema=PAIR_ACK_SCHEMA)
        sealed = sealer.seal(_canonical(inner))
    except (EnvelopeError, KeyError) as exc:
        raise RelayPairError("密封配对确认失败: %s" % type(exc).__name__) from None
    return {"v": PAIR_PAYLOAD_VERSION, "run_id": rid, "sealed": _b64encode(sealed)}


def open_pair_ack(resp: Any, runner_pair: HostKeyPair, run_id: str) -> Dict[str, Any]:
    """Runner 侧：解封并校验 Host 确认；失败抛 RelayPairError。"""
    if not isinstance(resp, dict) or resp.get("v") != PAIR_PAYLOAD_VERSION:
        raise RelayPairError("配对确认版本不受支持")
    if str(resp.get("run_id")) != str(run_id):
        raise RelayPairError("配对确认 run_id 不一致")
    sealed = _b64decode(resp.get("sealed"))
    try:
        plain = decrypt_envelope(runner_pair, sealed, plaintext_schema=PAIR_ACK_SCHEMA)
    except EnvelopeError as exc:
        raise RelayPairError("解封配对确认失败: %s" % type(exc).__name__) from None
    try:
        inner = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RelayPairError("配对确认明文不是合法 JSON") from None
    if not isinstance(inner, dict) or inner.get("paired") is not True \
            or str(inner.get("run_id")) != str(run_id):
        raise RelayPairError("配对确认内容非法")
    return inner


def post_pair(endpoint: str, request_obj: Dict[str, Any],
              timeout: float = 30.0) -> Tuple[int, Dict[str, Any]]:
    """Runner 侧：POST 配对请求到 ``<endpoint>/v1/relay/pair``；返回 (status, json)。

    网络错误抛 RelayPairError；HTTP 错误返回其状态码与（可解析的）JSON body。
    日志/异常绝不回显 endpoint/request_obj。
    """
    parsed = urllib.parse.urlsplit(endpoint if isinstance(endpoint, str) else "")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise RelayPairError("relay endpoint 必须是 http(s) URL")
    url = endpoint.rstrip("/") + PAIR_PATH
    body = _canonical(request_obj)
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=max(1.0, float(timeout))) as resp:  # noqa: S310
            status = int(getattr(resp, "status", 0) or 0)
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            raw = exc.read()
        except Exception:  # noqa: BLE001
            raw = b""
    except Exception as exc:  # noqa: BLE001 - 连接/超时只报类型
        raise RelayPairError("配对请求网络失败: %s" % type(exc).__name__) from None
    try:
        data = json.loads(raw.decode("utf-8") or "{}")
    except (UnicodeDecodeError, ValueError):
        data = {}
    return status, data if isinstance(data, dict) else {}


class PairingAuthority:
    """Host 侧配对裁决：验签 + 核对 run + write-once 绑定。

    ``verify`` 可注入（测试用假验签）；缺省用 ``oidc_verify`` + JWKS。成功配对调用
    ``on_bound(relay_token, agent_token)``（由 HostRelay 接线到 set_token + 记录）。
    """

    def __init__(self, host_pair: HostKeyPair, *,
                 verify: Optional[Callable[[str, str, str, str], Dict[str, Any]]] = None,
                 jwks: Any = None, audience: str = "gha-relay",
                 clock_skew: float = 120.0,
                 on_bound: Optional[Callable[[str, str], None]] = None):
        self._host_pair = host_pair
        self._audience = audience
        self._clock_skew = clock_skew
        self._on_bound = on_bound
        if verify is not None:
            self._verify = verify
        else:
            from .oidc_verify import JwksCache, verify_oidc_token
            cache = jwks if jwks is not None else JwksCache()

            def _default_verify(jwt: str, repo: str, rid: str, attempt: str) -> Dict[str, Any]:
                return verify_oidc_token(jwt, expected_repository=repo, expected_run_id=rid,
                                         expected_run_attempt=attempt, jwks=cache,
                                         audience=self._audience, clock_skew=self._clock_skew)
            self._verify = _default_verify
        self._lock = threading.Lock()
        self._expected: Optional[Tuple[str, str, str]] = None
        self._bound = False
        self._agent_token: Optional[str] = None
        self._bound_event = threading.Event()

    def expect(self, repository: str, run_id: str, run_attempt: str) -> None:
        """限定配对只接受该 run；换 run 时复位 write-once 绑定（多阶段编排复用同一 Host）。"""
        repo, rid, attempt = _check_run_fields(repository, run_id, run_attempt)
        with self._lock:
            if self._expected != (repo, rid, attempt):
                self._bound = False
                self._agent_token = None
                self._bound_event.clear()
            self._expected = (repo, rid, attempt)

    def set_on_bound(self, cb: Callable[[str, str], None]) -> None:
        """接线绑定回调（HostRelay 用它把 relay_token 注册到 RelayServer）。"""
        self._on_bound = cb

    @property
    def bound(self) -> bool:
        return self._bound

    @property
    def agent_token(self) -> Optional[str]:
        return self._agent_token

    def wait_bound(self, timeout: float) -> bool:
        return self._bound_event.wait(max(0.0, float(timeout)))

    def handle(self, outer: Any) -> Tuple[int, Dict[str, Any]]:
        """RelayServer 的 pair_handler：返回 (HTTP status, response dict)。"""
        with self._lock:
            expected = self._expected
        if expected is None:
            return 404, {"error": "not found"}
        if not isinstance(outer, dict):
            return 400, {"error": "invalid payload"}
        outer_run = (outer.get("repository"), outer.get("run_id"), outer.get("run_attempt"))
        if outer_run != expected:
            return 404, {"error": "not found"}
        try:
            inner = open_pair_request(outer, self._host_pair)
        except RelayPairError:
            return 403, {"error": "forbidden"}
        repo, rid, attempt = expected
        try:
            self._verify(inner["oidc_jwt"], repo, rid, attempt)
        except Exception:  # noqa: BLE001 - 验签失败一律 403，不回显原因细节
            return 403, {"error": "forbidden"}
        with self._lock:
            if self._bound:
                return 409, {"error": "already paired"}
            relay_token = inner["relay_token"]
            agent_token = inner["agent_token"]
            if self._on_bound is not None:
                try:
                    self._on_bound(relay_token, agent_token)
                except Exception:  # noqa: BLE001 - 绑定失败 fail-closed
                    return 403, {"error": "forbidden"}
            self._bound = True
            self._agent_token = agent_token
            self._bound_event.set()
        try:
            ack = build_pair_ack(rid, inner["runner_public_key"])
        except RelayPairError:
            return 403, {"error": "forbidden"}
        return 200, ack