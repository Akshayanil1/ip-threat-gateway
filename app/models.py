from pydantic import BaseModel
from typing import Optional
from enum import Enum


class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    UNKNOWN = "unknown"


class IPCheckResponse(BaseModel):
    ip: str
    verdict: Verdict
    is_threat: bool
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    cached: bool = False


class ThreatLoadResponse(BaseModel):
    loaded: int
    source: str
    status: str


class StatsResponse(BaseModel):
    threat_ips: int
    cached_lookups: int
