"""GitHub Actions OIDC 身份令牌验签（Host 侧）。

Runner 在 workflow 内取得 GitHub 签发的 JWT（``permissions: id-token: write``，
audience 固定 ``gha-relay``），配对时密封交给 Host。Host 用 GitHub 公开 JWKS 验签
并核对 ``repository`` / ``run_id`` / ``run_attempt`` / ``event_name`` 等声明，从而
密码学证明"对端就是 repo X 的 run Y"——无需任何预共享秘密。

V1 真机实测（run 48536797669）：``alg=RS256``；令牌寿命 ``exp-iat=300s``、
``nbf=iat-300s``；``run_id`` / ``run_attempt`` 均为**字符串**；``sub`` 带数字 ID
（``repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:…``），故身份核对一律走显式声明，
不以 ``sub`` 前缀判断。

安全边界：任何失败都抛 ``OidcError``，消息只含失败原因类别/声明名，**绝不回显
JWT 本身或签名材料**。JWKS 只读公钥，按 ``kid`` 缓存，未知 kid 限速刷新一次。
"""

from __future__ import annotations

import base64
import binascii
import json
import threading
import time
import urllib.request
from typing import Any, Callable, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

__all__ = [
    "OidcError",
    "DEFAULT_ISSUER",
    "DEFAULT_JWKS_URL",
    "DEFAULT_AUDIENCE",
    "JwksCache",
    "verify_oidc_token",
]

DEFAULT_ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_JWKS_URL = DEFAULT_ISSUER + "/.well-known/jwks"
DEFAULT_AUDIENCE = "gha-relay"
# 与 gh_rendezvous.CLOCK_SKEW_SECONDS 同口径：Host/Runner 时钟差容忍
DEFAULT_CLOCK_SKEW = 120
# 未知 kid 触发 JWKS 刷新的最小间隔（秒），防止被伪造 kid 打爆网络
_REFRESH_MIN_INTERVAL = 60.0

# request_fn(url) -> bytes（GET）；可注入替代实现便于脱网测试
RequestFn = Callable[[str], bytes]


class OidcError(Exception):
    """OIDC 令牌不可验签或声明核对失败。消息不含 JWT/签名材料。"""


def _b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise OidcError("base64url 段为空")
    pad = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except (binascii.Error, ValueError) as exc:
        raise OidcError("base64url 段非法: %s" % type(exc).__name__) from None


def _default_request(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310 - 固定 https 常量
        return resp.read()


def _jwk_to_public_key(jwk: Dict[str, Any]) -> rsa.RSAPublicKey:
    if jwk.get("kty") != "RSA":
        raise OidcError("JWKS 键类型不是 RSA")
    try:
        n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
        e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
    except (KeyError, OidcError) as exc:
        raise OidcError("JWKS 键缺少 n/e") from None
    if n <= 0 or e <= 0:
        raise OidcError("JWKS 键 n/e 非法")
    try:
        return rsa.RSAPublicNumbers(e, n).public_key()
    except (ValueError, OverflowError) as exc:
        raise OidcError("JWKS 键无法构造公钥: %s" % type(exc).__name__) from None


class JwksCache:
    """按 kid 缓存 GitHub OIDC 公钥；未知 kid 限速刷新一次。线程安全。"""

    def __init__(self, jwks_url: str = DEFAULT_JWKS_URL, *,
                 request_fn: Optional[RequestFn] = None,
                 refresh_min_interval: float = _REFRESH_MIN_INTERVAL):
        self._url = jwks_url
        self._request = request_fn or _default_request
        self._refresh_min_interval = max(0.0, float(refresh_min_interval))
        self._lock = threading.Lock()
        self._keys: Dict[str, rsa.RSAPublicKey] = {}
        self._last_fetch = 0.0

    def _fetch(self) -> None:
        raw = self._request(self._url)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise OidcError("JWKS 不是合法 JSON: %s" % type(exc).__name__) from None
        keys = data.get("keys") if isinstance(data, dict) else None
        if not isinstance(keys, list):
            raise OidcError("JWKS 缺少 keys 数组")
        parsed: Dict[str, rsa.RSAPublicKey] = {}
        for jwk in keys:
            if not isinstance(jwk, dict):
                continue
            kid = jwk.get("kid")
            if not isinstance(kid, str) or not kid:
                continue
            if jwk.get("alg") not in (None, "RS256"):
                continue
            try:
                parsed[kid] = _jwk_to_public_key(jwk)
            except OidcError:
                continue
        if not parsed:
            raise OidcError("JWKS 无可用 RS256 键")
        self._keys = parsed
        self._last_fetch = time.monotonic()

    def get_key(self, kid: str) -> rsa.RSAPublicKey:
        if not isinstance(kid, str) or not kid:
            raise OidcError("JWT header 缺少 kid")
        with self._lock:
            key = self._keys.get(kid)
            if key is not None:
                return key
            now = time.monotonic()
            if self._keys and (now - self._last_fetch) < self._refresh_min_interval:
                raise OidcError("未知 kid 且刷新冷却中")
            self._fetch()
            key = self._keys.get(kid)
            if key is None:
                raise OidcError("JWKS 中不存在该 kid")
            return key


def verify_oidc_token(token: str, *, expected_repository: str, expected_run_id: str,
                      expected_run_attempt: str, jwks: JwksCache,
                      audience: str = DEFAULT_AUDIENCE, issuer: str = DEFAULT_ISSUER,
                      now: Optional[float] = None,
                      clock_skew: float = DEFAULT_CLOCK_SKEW,
                      expected_event: str = "workflow_dispatch") -> Dict[str, Any]:
    """验签 + 声明核对；成功返回 claims，失败抛 OidcError（不回显令牌）。"""
    if not isinstance(token, str) or token.count(".") != 2:
        raise OidcError("JWT 形状非法")
    h_b64, p_b64, s_b64 = token.split(".")
    try:
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        claims = json.loads(_b64url_decode(p_b64).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, OidcError) as exc:
        raise OidcError("JWT 段解码失败: %s" % type(exc).__name__) from None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise OidcError("JWT 段不是 JSON 对象")
    if header.get("alg") != "RS256":
        raise OidcError("JWT alg 不是 RS256")
    kid = header.get("kid")
    try:
        signature = _b64url_decode(s_b64)
    except OidcError:
        raise OidcError("JWT 签名段非法") from None
    public_key = jwks.get_key(kid if isinstance(kid, str) else "")
    signing_input = (h_b64 + "." + p_b64).encode("ascii")
    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise OidcError("JWT 签名校验失败") from None
    except Exception as exc:  # noqa: BLE001 - fail-closed
        raise OidcError("JWT 验签异常: %s" % type(exc).__name__) from None

    ts = time.time() if now is None else float(now)
    skew = max(0.0, float(clock_skew))
    if claims.get("iss") != issuer:
        raise OidcError("iss 不匹配")
    aud = claims.get("aud")
    aud_ok = aud == audience or (isinstance(aud, list) and audience in aud)
    if not aud_ok:
        raise OidcError("aud 不匹配")
    for name in ("exp", "iat"):
        if not isinstance(claims.get(name), (int, float)):
            raise OidcError("缺少时间声明 %s" % name)
    if ts + skew < float(claims["iat"]):
        raise OidcError("iat 在未来")
    if ts - skew >= float(claims["exp"]):
        raise OidcError("令牌已过期")
    nbf = claims.get("nbf")
    if isinstance(nbf, (int, float)) and ts + skew < float(nbf):
        raise OidcError("nbf 未到")

    if claims.get("repository") != expected_repository:
        raise OidcError("repository 不匹配")
    owner = expected_repository.split("/", 1)[0] if "/" in expected_repository else ""
    if owner and claims.get("repository_owner") != owner:
        raise OidcError("repository_owner 不匹配")
    # run_id / run_attempt 实测为字符串；统一转字符串比较，容忍数字形态
    if str(claims.get("run_id")) != str(expected_run_id):
        raise OidcError("run_id 不匹配")
    if str(claims.get("run_attempt")) != str(expected_run_attempt):
        raise OidcError("run_attempt 不匹配")
    if expected_event and claims.get("event_name") != expected_event:
        raise OidcError("event_name 不匹配")
    return claims