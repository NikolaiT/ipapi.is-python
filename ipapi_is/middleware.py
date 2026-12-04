"""Zero-dependency ASGI (FastAPI/Starlette) and Flask middleware for ipapi.is."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Callable, Sequence

from . import Client, DEFAULT_BLOCK, Verdict, normalize


def _header(scope: dict[str, Any], name: bytes) -> str:
    for k, v in scope.get("headers") or ():
        if k.lower() == name:
            return v.decode("latin1")
    return ""


def _default_asgi_ip(scope: dict[str, Any], trust_proxy: bool) -> str:
    if trust_proxy:
        xff = _header(scope, b"x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
        xri = _header(scope, b"x-real-ip")
        if xri:
            return xri.strip()
    client = scope.get("client")
    return client[0] if client else ""


def asgi_guard(
    app: Any,
    *,
    client: Client | None = None,
    key: str | None = None,
    base_url: str | None = None,
    block: Sequence[str] = DEFAULT_BLOCK,
    mode: str = "block",
    fail_open: bool = True,
    trust_proxy: bool = False,
    paths: Sequence[str] | None = None,
    ip_extractor: Callable[[dict[str, Any]], str] | None = None,
    on_error: Callable[[Exception, dict[str, Any]], None] | None = None,
) -> Callable[..., Any]:
    """Wrap any ASGI app (FastAPI, Starlette, Litestar) to flag or block VPN/proxy/Tor traffic.

    Sets `scope["state"]["ipapi"]` (accessible as `request.state.ipapi` in FastAPI).
    """
    ipapi = client or Client(key=key, base_url=base_url)
    path_set = set(paths) if paths else None

    async def middleware(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or (path_set is not None and scope.get("path") not in path_set):
            await app(scope, receive, send)
            return

        ip = ip_extractor(scope) if ip_extractor else _default_asgi_ip(scope, trust_proxy)
        try:
            verdict = await asyncio.to_thread(ipapi.check, ip, block=block)
        except Exception as exc:
            if on_error:
                on_error(exc, scope)
            if not fail_open:
                raise
            verdict = Verdict(ip=normalize(ip), blocked=False, error=str(exc))

        state = scope.setdefault("state", {})
        state["ipapi"] = verdict

        if verdict.blocked and mode == "block":
            payload = json.dumps({"error": "Requests from VPNs, proxies and Tor are not accepted here."}).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            })
            await send({"type": "http.response.body", "body": payload})
            return

        await app(scope, receive, send)

    return middleware


def flask_guard(
    *,
    client: Client | None = None,
    key: str | None = None,
    base_url: str | None = None,
    block: Sequence[str] = DEFAULT_BLOCK,
    mode: str = "block",
    fail_open: bool = True,
    trust_proxy: bool = False,
    on_error: Callable[[Exception], None] | None = None,
) -> Callable[[], Any]:
    """Return a Flask `before_request` hook that sets `flask.g.ipapi` and blocks when configured."""
    ipapi = client or Client(key=key, base_url=base_url)

    def before_request() -> Any:
        from flask import g, jsonify, request  # type: ignore[import-not-found]

        ip = ""
        if trust_proxy and request.headers.get("X-Forwarded-For"):
            ip = request.headers["X-Forwarded-For"].split(",")[0].strip()
        elif trust_proxy and request.headers.get("X-Real-IP"):
            ip = request.headers["X-Real-IP"].strip()
        else:
            ip = request.remote_addr or ""

        try:
            verdict = ipapi.check(ip, block=block)
        except Exception as exc:
            if on_error:
                on_error(exc)
            if not fail_open:
                raise
            verdict = Verdict(ip=normalize(ip), blocked=False, error=str(exc))

        g.ipapi = verdict
        if verdict.blocked and mode == "block":
            return jsonify({"error": "Requests from VPNs, proxies and Tor are not accepted here."}), 403
        return None

    return before_request
