import logging
from typing import Optional

import httpx

from app.redis_client import get_redis
from app.config import THREAT_SET_KEY, THREAT_FEED_URL

logger = logging.getLogger(__name__)


def parse_ip_line(line: str) -> Optional[str]:
    line = line.strip()
    if not line or line.startswith("#") or line.startswith("//"):
        return None
    ip = line.split("#")[0].split("//")[0].split(",")[0].strip()
    if not ip:
        return None
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    try:
        for part in parts:
            num = int(part)
            if num < 0 or num > 255:
                return None
        return ip
    except ValueError:
        return None


def load_threats_from_feed(feed_url: str = None) -> dict:
    url = feed_url or THREAT_FEED_URL
    r = get_redis()

    logger.info(f"Downloading threat feed from {url}")
    try:
        resp = httpx.get(url, timeout=60, follow_redirects=True)
        resp.raise_for_status()
    except Exception as e:
        logger.error(f"Failed to download feed: {e}")
        return {"loaded": 0, "source": url, "status": f"error: {e}"}

    lines = resp.text.splitlines()
    valid_ips = []
    for line in lines:
        ip = parse_ip_line(line)
        if ip:
            valid_ips.append(ip)

    if not valid_ips:
        return {"loaded": 0, "source": url, "status": "no valid IPs found"}

    r.delete(THREAT_SET_KEY)

    batch_size = 5000
    for i in range(0, len(valid_ips), batch_size):
        batch = valid_ips[i : i + batch_size]
        r.sadd(THREAT_SET_KEY, *batch)

    loaded = r.scard(THREAT_SET_KEY)
    logger.info(f"Loaded {loaded} threat IPs into Redis set")
    return {"loaded": loaded, "source": url, "status": "success"}


def is_threat_ip(ip: str) -> bool:
    r = get_redis()
    return r.sismember(THREAT_SET_KEY, ip)
