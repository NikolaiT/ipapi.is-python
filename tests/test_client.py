"""Unit and integration tests for ipapi_is (stdlib unittest, zero deps)."""

from __future__ import annotations

import asyncio
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import unittest

from ipapi_is import Client, IpapiError, asgi_guard, extract_ips, is_private

VPN_RESP = {
    "ip": "85.203.46.163",
    "is_vpn": True,
    "is_proxy": False,
    "is_tor": False,
    "is_datacenter": False,
    "vpn": {"service": "Private Internet Access"},
}
HOME_RESP = {"ip": "94.139.28.254", "is_vpn": False, "is_proxy": False, "is_tor": False}
BOT_RESP = {"ip": "66.249.70.224", "is_crawler": "GoogleBot", "is_datacenter": True}
ZSCALER_RESP = {
    "ip": "165.225.10.1",
    "is_vpn": False,
    "is_datacenter": False,
    "egress_service": {"type": "secure_web_gateway", "provider": "Zscaler"},
}


class _MockApi:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                parent.calls.append({"body": body, "auth": self.headers.get("Authorization", "")})

                if body.get("q") == "192.0.2.99":
                    payload = json.dumps({"error": "Quota exceeded", "error_code": "ERR_QUOTA"}).encode()
                    self.send_response(429)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                if body.get("format") == "toon":
                    text = f"ip: {body.get('q') or ','.join(body.get('ips', []))}\nis_vpn: true"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(text.encode())
                    return

                fixtures = {
                    VPN_RESP["ip"]: VPN_RESP,
                    HOME_RESP["ip"]: HOME_RESP,
                    BOT_RESP["ip"]: BOT_RESP,
                    ZSCALER_RESP["ip"]: ZSCALER_RESP,
                }
                if "ips" in body:
                    out = {ip: fixtures.get(ip, {"ip": ip, "is_vpn": False}) for ip in body["ips"]}
                else:
                    q = body.get("q", HOME_RESP["ip"])
                    out = fixtures.get(q, {"ip": q, "is_vpn": False})

                payload = json.dumps(out).encode()
                use_gzip = "gzip" in self.headers.get("Accept-Encoding", "").lower() and "ips" in body
                if use_gzip:
                    payload = gzip.compress(payload)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                if use_gzip:
                    self.send_header("Content-Encoding", "gzip")
                self.end_headers()
                self.wfile.write(payload)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}/"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class TestIpapiClient(unittest.TestCase):
    def setUp(self) -> None:
        self.mock = _MockApi()
        self.client = Client(key="ro_py_secret", base_url=self.mock.base_url)

    def tearDown(self) -> None:
        self.mock.close()

    def test_lookup_sends_bearer_header_and_caches(self) -> None:
        r1 = self.client.lookup(VPN_RESP["ip"])
        r2 = self.client.lookup(f"::ffff:{VPN_RESP['ip']}")
        self.assertEqual(r1["vpn"]["service"], "Private Internet Access")
        self.assertEqual(r1, r2)
        self.assertEqual(len(self.mock.calls), 1)
        self.assertEqual(self.mock.calls[0]["auth"], "Bearer ro_py_secret")

    def test_lookup_many_chunks_1000_and_uses_cache(self) -> None:
        ips = [f"198.51.{(i // 250) + 1}.{(i % 250) + 1}" for i in range(1030)]
        out = self.client.lookup_many(ips)
        self.assertEqual(len(out), 1030)
        self.assertEqual([len(c["body"]["ips"]) for c in self.mock.calls], [1000, 30])
        self.client.lookup_many(ips[:5])
        self.assertEqual(len(self.mock.calls), 2)

    def test_lookup_raw_toon(self) -> None:
        toon = self.client.lookup_raw(VPN_RESP["ip"], fmt="toon")
        self.assertIn("is_vpn: true", toon)

    def test_api_error_preserves_status_and_code(self) -> None:
        with self.assertRaises(IpapiError) as ctx:
            self.client.lookup("192.0.2.99")
        self.assertEqual(ctx.exception.status, 429)
        self.assertEqual(ctx.exception.code, "ERR_QUOTA")

    def test_private_ips_skipped_and_extract_ips(self) -> None:
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "100.64.0.1", "::1", "fe80::1", "::ffff:10.0.0.1"):
            self.assertTrue(is_private(ip), ip)
            verdict = self.client.check(ip)
            self.assertTrue(verdict.private)
            self.assertFalse(verdict.blocked)
        self.assertEqual(len(self.mock.calls), 0)

        pub, priv = extract_ips("12:34:56 login 85.203.46.163:443 [2606:4700:4700::1111] 10.0.0.1 2001:db8::1 85.203.46.163")
        self.assertEqual(pub, ["85.203.46.163", "2606:4700:4700::1111"])
        self.assertEqual(priv, ["10.0.0.1", "2001:db8::1"])

    def test_check_handles_string_crawler_and_warnings(self) -> None:
        v_bot = self.client.check(BOT_RESP["ip"], block=("crawler",))
        self.assertTrue(v_bot.blocked)
        self.assertEqual(v_bot.reasons, ["crawler"])

        v_swg = self.client.check(ZSCALER_RESP["ip"])
        self.assertFalse(v_swg.blocked)
        self.assertTrue(any("Zscaler" in w for w in v_swg.warnings))

    def test_asgi_guard_block_and_allow(self) -> None:
        reached: list[object] = []

        async def inner(scope: dict, receive: object, send: object) -> None:
            reached.append(scope["state"]["ipapi"])
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        guarded = asgi_guard(inner, client=self.client, block=("vpn", "proxy", "tor"))

        async def call(ip: str) -> int:
            status = 0

            async def send(msg: dict) -> None:
                nonlocal status
                if msg["type"] == "http.response.start":
                    status = msg["status"]

            await guarded({"type": "http", "path": "/signup", "client": (ip, 12345), "headers": []}, None, send)
            return status

        self.assertEqual(asyncio.run(call(VPN_RESP["ip"])), 403)
        self.assertEqual(len(reached), 0)
        self.assertEqual(asyncio.run(call(HOME_RESP["ip"])), 200)
        self.assertEqual(len(reached), 1)


if __name__ == "__main__":
    unittest.main()
