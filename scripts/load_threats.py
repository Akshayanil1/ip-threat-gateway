import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import THREAT_FEED_URL
from app.threat_loader import load_threats_from_feed


def main():
    feed_url = sys.argv[1] if len(sys.argv) > 1 else THREAT_FEED_URL
    print(f"Loading threats from: {feed_url}")
    result = load_threats_from_feed(feed_url)
    print(f"Result: {result}")


if __name__ == "__main__":
    main()
