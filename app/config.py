import os
from dotenv import load_dotenv

load_dotenv()

REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))
REDIS_DB = int(os.getenv("REDIS_DB", 0))

THREAT_FEED_URL = os.getenv(
    "THREAT_FEED_URL",
    "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
)
THREAT_CACHE_TTL = int(os.getenv("THREAT_CACHE_TTL", 86400))
GEO_DB_PATH = os.getenv("GEO_DB_PATH", "/app/data/GeoLite2-Country.mmdb")
CACHE_PREFIX = "ip:"
THREAT_SET_KEY = "threat:ips"
