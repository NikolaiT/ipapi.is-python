# ipapi-is

Zero-dependency Python SDK and FastAPI/Flask guard middleware for [ipapi.is](https://ipapi.is/?ref=pypi) — geolocation, ASN, company & org type, reverse DNS `hostname`, named VPN exit nodes, proxy, Tor, datacenter, managed egress (`egress_service`), and abuser detection.

```sh
pip install ipapi-is
```

Get a free API key (1,000 lookups/day, commercial use included) at [ipapi.is/app/signup](https://ipapi.is/app/signup?ref=pypi). For apps and AI agents, create a scoped **lookup-only key (`ro_*`)** at [ipapi.is/app/home](https://ipapi.is/app/home) and set `IPAPI_KEY=ro_...`.

## Quick start

```python
from ipapi_is import Client, lookup, lookup_raw, check

# Single lookup (uses IPAPI_KEY from env, sent via Authorization: Bearer + JSON body)
info = lookup("85.203.46.163")
print(info["is_vpn"], info["vpn"]["service"])

# LLM-compact TOON format (~40-60% fewer tokens than JSON)
toon_text = lookup_raw("8.8.8.8", fmt="toon")

# Bulk lookup (automatically chunked 1,000 per request + cached)
client = Client()
results = client.lookup_many(["1.1.1.1", "8.8.8.8", "AS15169"])

# Policy check with false-positive warnings (CGNAT, Starlink, Zscaler SWG, anycast)
verdict = check("85.203.46.163", block=("vpn", "proxy", "tor"))
if verdict.blocked:
    print(f"Blocked ({verdict.reasons}), VPN={verdict.vpn}")
```

## FastAPI / Starlette middleware

```python
from fastapi import FastAPI, Request
from ipapi_is import asgi_guard

app = FastAPI()
app.add_middleware(asgi_guard, block=("vpn", "proxy", "tor"), paths=("/signup", "/login"))

@app.post("/signup")
async def signup(request: Request):
    verdict = request.state.ipapi
    return {"ok": True, "ip": verdict.ip}
```

## Flask hook

```python
from flask import Flask, g
from ipapi_is import flask_guard

app = Flask(__name__)
app.before_request(flask_guard(block=("vpn", "proxy", "tor"), mode="flag"))
```

## Self-hosted Business `.ipdb`

Point `IPAPI_BASE_URL=http://127.0.0.1:3899` (or `Client(base_url="http://127.0.0.1:3899")`) at your local `ipapid` server for sub-millisecond air-gapped lookups.

## License

MIT.
