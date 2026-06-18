# IP Threat Gateway

IP Intelligence & Threat Gateway that sits in front of your applications, checks incoming IPs against known threat feeds and GeoIP data, and decides whether to allow the connection.

## Architecture

```
                ┌──────────────────────────────┐
                │          Nginx               │
                │   (auth_request module)      │
                └──────┬───────────┬───────────┘
                       │           │
          ┌────────────┘           └────────────┐
          ▼                                     ▼
┌─────────────────┐                  ┌─────────────────┐
│  Gateway API    │                  │   Protected     │
│  (FastAPI)      │                  │   Application   │
│  Port 8000      │                  │   Port 8080     │
└────────┬────────┘                  └─────────────────┘
         │
         ▼
┌─────────────────┐
│     Redis       │
│  - Threat Set   │
│  - Cache TTL    │
└─────────────────┘
```

## How It Works

1. **Nginx auth_request**: Pauses traffic and asks Gateway API if the IP is safe
2. **Redis cache check**: If IP was recently checked, return cached result instantly
3. **Threat feed check**: If not cached, check against Redis Set of known malicious IPs
4. **GeoIP lookup**: Query local MaxMind database for country information
5. **Cache with TTL**: Store result in Redis with 24-hour expiry (SETEX pattern)
6. **Nginx decision**: 200 = allow through, 403 = drop connection

## Quick Start

### Docker (Recommended)

```bash
docker compose up -d --build
```

### Manual Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Download GeoLite2 database (requires MaxMind license key)
# Place GeoLite2-Country.mmdb in ./data/

# Load threat feed into Redis
python scripts/load_threats.py

# Start Redis
redis-server &

# Start the API
python -m app.main
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/check?ip=<ip>` | Check if an IP is safe |
| `POST` | `/load-threats` | Load/reload threat feed |
| `GET` | `/stats` | View statistics |
| `GET` | `/health` | Health check |

## Usage Examples

### Check an IP

```bash
curl http://localhost:8000/check?ip=8.8.8.8
```

Response:
```json
{
  "ip": "8.8.8.8",
  "verdict": "allow",
  "is_threat": false,
  "country_code": "US",
  "country_name": "United States",
  "cached": false
}
```

### Load Threat Feed

```bash
curl -X POST http://localhost:8000/load-threats
```

### View Stats

```bash
curl http://localhost:8000/stats
```

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `REDIS_HOST` | `localhost` | Redis host |
| `REDIS_PORT` | `6379` | Redis port |
| `REDIS_DB` | `0` | Redis database |
| `THREAT_FEED_URL` | ipsum CSV | URL of threat IP list |
| `THREAT_CACHE_TTL` | `86400` | Cache TTL in seconds (24h) |
| `GEO_DB_PATH` | `/app/data/GeoLite2-Country.mmdb` | MaxMind DB path |

## Redis Data Structures

| Key | Type | Purpose |
|-----|------|---------|
| `threat:ips` | SET | Known malicious IPs |
| `ip:<address>` | STRING (JSON) | Cached check results with TTL |

## Tech Stack

- **FastAPI** - High-performance Python API
- **Redis** - Threat set + read-through cache with TTL (SETEX)
- **MaxMind GeoIP2** - Local IP geolocation database
- **httpx** - Threat feed download
- **Nginx** - auth_request module for traffic gating
- **Docker** - Containerized deployment

## License

MIT
