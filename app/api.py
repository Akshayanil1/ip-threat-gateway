import json
import logging

from fastapi import FastAPI, Query, HTTPException
from fastapi.responses import HTMLResponse

from app.models import IPCheckResponse, ThreatLoadResponse, StatsResponse, Verdict
from app.redis_client import get_redis
from app.threat_loader import load_threats_from_feed, is_threat_ip
from app.geo import lookup_country
from app.config import CACHE_PREFIX, THREAT_CACHE_TTL, THREAT_SET_KEY

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="IP Threat Gateway",
    description="IP Intelligence & Threat Gateway - checks incoming IPs against known threats and GeoIP data",
    version="1.0.0",
)


@app.get("/health")
def health_check():
    try:
        r = get_redis()
        r.ping()
        return {"status": "healthy", "redis": "connected"}
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Redis unavailable: {str(e)}")


@app.get("/check", response_model=IPCheckResponse)
def check_ip(ip: str = Query(..., description="IP address to check")):
    r = get_redis()

    cache_key = f"{CACHE_PREFIX}{ip}"
    cached = r.get(cache_key)
    if cached:
        data = json.loads(cached)
        data["cached"] = True
        return IPCheckResponse(**data)

    threat = is_threat_ip(ip)
    country_code, country_name = lookup_country(ip)

    verdict = Verdict.DENY if threat else Verdict.ALLOW

    result = {
        "ip": ip,
        "verdict": verdict.value,
        "is_threat": threat,
        "country_code": country_code,
        "country_name": country_name,
        "cached": False,
    }

    r.setex(cache_key, THREAT_CACHE_TTL, json.dumps(result))

    return IPCheckResponse(**result)


@app.post("/load-threats", response_model=ThreatLoadResponse)
def load_threat_feed(feed_url: str = Query(None, description="Optional custom feed URL")):
    result = load_threats_from_feed(feed_url)
    return ThreatLoadResponse(**result)


@app.get("/stats", response_model=StatsResponse)
def get_stats():
    r = get_redis()
    threat_count = r.scard(THREAT_SET_KEY)

    cached_count = 0
    cursor = 0
    while True:
        cursor, keys = r.scan(cursor, match=f"{CACHE_PREFIX}*", count=100)
        cached_count += len(keys)
        if cursor == 0:
            break

    return StatsResponse(threat_ips=threat_count, cached_lookups=cached_count)


@app.get("/", response_class=HTMLResponse)
def root():
    return """
    <html>
    <head><title>IP Threat Gateway</title></head>
    <body>
        <h1>IP Threat Gateway</h1>
        <p>This gateway protects your applications from malicious IPs.</p>
        <h2>Endpoints:</h2>
        <ul>
            <li><a href="/docs">/docs</a> - Swagger UI</li>
            <li><code>GET /check?ip=1.2.3.4</code> - Check an IP</li>
            <li><code>POST /load-threats</code> - Load threat feed</li>
            <li><code>GET /stats</code> - View statistics</li>
            <li><code>GET /health</code> - Health check</li>
        </ul>
    </body>
    </html>
    """
