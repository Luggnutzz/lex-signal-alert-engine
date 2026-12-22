import csv
import hashlib
import io
import json
import os
import re
from datetime import datetime, timezone, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import firebase_admin
import requests
from firebase_admin import credentials, messaging

INCIDENTS_URL = (
    "https://raw.githubusercontent.com/lfucg/traffic-data/"
    "gh-pages/traffic-incidents.csv"
)
CLOSURES_URL = (
    "https://raw.githubusercontent.com/lfucg/traffic-data/"
    "gh-pages/scheduled-closures.csv"
)
FIRE_URL = "https://fire.lexingtonky.gov/open/status/status.htm"


# Lexington's official News page uses this public search endpoint.
NEWS_API_URL = "https://www.lexingtonky.gov/api/search/articles"
NEWS_SEARCH_TERMS = ("road closure", "road work", "construction")
NEWS_MAX_PAGES_PER_TERM = 1


STATE_FILE = Path("state.json")
LOCAL_TIMEZONE = ZoneInfo("America/New_York")

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
)

session = requests.Session()
session.headers.update({"User-Agent": USER_AGENT})


def initialize_firebase():
    service_json = os.environ["FIREBASE_SERVICE_ACCOUNT_JSON"]
    service_account = json.loads(service_json)

    if not firebase_admin._apps:
        firebase_admin.initialize_app(
            credentials.Certificate(service_account)
        )
