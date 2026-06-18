import os
import logging
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

_reader = None


def _get_reader():
    global _reader
    if _reader is not None:
        return _reader

    db_path = os.environ.get("GEO_DB_PATH", "/app/data/GeoLite2-Country.mmdb")
    if not os.path.exists(db_path):
        logger.warning(f"GeoIP database not found at {db_path}")
        return None

    try:
        import geoip2.database
        import geoip2.errors
        _reader = geoip2.database.Reader(db_path)
        logger.info(f"Loaded GeoIP database from {db_path}")
        return _reader
    except Exception as e:
        logger.error(f"Failed to load GeoIP database: {e}")
        return None


def lookup_country(ip: str) -> Tuple[Optional[str], Optional[str]]:
    reader = _get_reader()
    if reader is None:
        return None, None

    try:
        import geoip2.errors
        resp = reader.country(ip)
        return resp.country.iso_code, resp.country.name
    except geoip2.errors.AddressNotFoundError:
        return None, None
    except Exception as e:
        logger.error(f"GeoIP lookup error for {ip}: {e}")
        return None, None
