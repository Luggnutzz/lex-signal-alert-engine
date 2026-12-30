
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


def fetch_text(url):
    response = session.get(url, timeout=30)
    response.raise_for_status()
    return response.text


def clean(value):
    return re.sub(r"\s+", " ", str(value or "")).strip()


def fingerprint(category, title, location, details):
    raw = "|".join([
        clean(category).lower(),
        clean(title).lower(),
        clean(location).lower(),
        clean(details).lower(),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def load_state():
    if not STATE_FILE.exists():
        return None

    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def save_state(state):
    STATE_FILE.write_text(
        json.dumps(state, indent=2),
        encoding="utf-8"
    )


def send_notification(topic, title, body, event_id, category):
    message = messaging.Message(
        notification=messaging.Notification(
            title=title[:100],
            body=body[:240],
        ),
        data={
            "incident_id": event_id,
            "category": category,
            "title": title[:100],
            "body": body[:240],
        },
        topic=topic,
    )

    message_id = messaging.send(message)
    print(f"Notification sent: {message_id} | {title}")


def parse_closure_start(value):
    """
    Accept only a date AND an explicit time.
    Never infer a start from closedUntil or a section heading.
    """

    value = clean(value)

    if not value:
        return None

    if not re.search(r"\d{1,2}:\d{2}", value):
        return None

    # First try ISO date/time, including timezone offsets.
    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=LOCAL_TIMEZONE)

        return parsed.astimezone(LOCAL_TIMEZONE)

    except ValueError:
        pass

    formats = [
        "%m/%d/%Y %I:%M %p",
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y %H:%M:%S",
        "%m-%d-%Y %I:%M %p",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%B %d, %Y %I:%M %p",
        "%b %d, %Y %I:%M %p",
    ]

    for date_format in formats:
        try:
            parsed = datetime.strptime(value, date_format)
            return parsed.replace(tzinfo=LOCAL_TIMEZONE)
        except ValueError:
            continue

    return None



def parse_ticker_date_heading(value, today=None):
    """Parse the explicit day shown in the traffic ticker's date heading."""
    value = clean(value)
    if not value or not re.search(r"closures? scheduled for", value, re.IGNORECASE):
        return None
    match = re.search(
        r"\b(January|February|March|April|May|June|July|August|September|October|November|December|Jan\.?|Feb\.?|Mar\.?|Apr\.?|Jun\.?|Jul\.?|Aug\.?|Sep\.?|Sept\.?|Oct\.?|Nov\.?|Dec\.?)\s+(\d{1,2})(?:,?\s+(20\d{2}))?\b",
        value,
        re.IGNORECASE,
    )
    if not match:
        return None
    month_text, day_text, year_text = match.groups()
    month_text = month_text.rstrip('.').lower()
    month_numbers = {
        'january': 1, 'jan': 1, 'february': 2, 'feb': 2,
        'march': 3, 'mar': 3, 'april': 4, 'apr': 4,
        'may': 5, 'june': 6, 'jun': 6, 'july': 7, 'jul': 7,
        'august': 8, 'aug': 8, 'september': 9, 'sep': 9, 'sept': 9,
        'october': 10, 'oct': 10, 'november': 11, 'nov': 11,
        'december': 12, 'dec': 12,
    }
    month = month_numbers.get(month_text)
    if not month:
        return None
    today = today or datetime.now(LOCAL_TIMEZONE).date()
    year = int(year_text) if year_text else today.year
    try:
        candidate = datetime(year, month, int(day_text)).date()
    except ValueError:
        return None
    # The ticker usually omits the year. Handle a genuine year rollover,
    # but reject stale headings rather than turning them into next year's date.
    if not year_text and candidate < today - timedelta(days=1):
        if today.month >= 11 and month <= 2:
            try:
                candidate = datetime(today.year + 1, month, int(day_text)).date()
            except ValueError:
                return None
    if candidate < today - timedelta(days=1) or candidate > today + timedelta(days=45):
        return None
    return candidate


def parse_ticker_time_heading(value):
    """Return the scheduled daily start time from a ticker time-group heading."""
    value = clean(value).lower()
    if not value:
        return None
    # "24 hrs/day" describes duration, not an exact start clock time.
    # Do not invent midnight as the start of an all-day closure.
    if re.search(r"\b24\s*hrs?\s*/\s*day\b|\b24\s*hours?\s*/\s*day\b", value):
        return None
    match = re.search(
        r"\b(\d{1,2})(?::(\d{2}))?\s*(a\.?m\.?|p\.?m\.?)\s*(?:-|–|—|to)\s*(\d{1,2})(?::(\d{2}))?\s*(a\.?m\.?|p\.?m\.?)\b",
        value,
        re.IGNORECASE,
    )
    if not match:
        return None
    hour, minute, meridiem = int(match.group(1)), int(match.group(2) or 0), match.group(3).replace('.', '').lower()
    if not 1 <= hour <= 12 or minute > 59:
        return None
    if meridiem == 'pm' and hour != 12:
        hour += 12
    elif meridiem == 'am' and hour == 12:
        hour = 0
    return (hour, minute)


def ticker_schedule_start(date_heading, time_heading, explicit_start=''):
    """Use the ticker's date heading plus each row's time-group heading."""
    explicit = parse_closure_start(explicit_start)
    if explicit:
        return explicit
    scheduled_date = parse_ticker_date_heading(date_heading)
    scheduled_time = parse_ticker_time_heading(time_heading)
    if not scheduled_date or not scheduled_time:
        return None
    hour, minute = scheduled_time
    return datetime(
        scheduled_date.year, scheduled_date.month, scheduled_date.day,
        hour, minute, tzinfo=LOCAL_TIMEZONE,
    )

def parse_csv_events(url, event_type):
    text = fetch_text(url)
    reader = csv.DictReader(io.StringIO(text))
    events = []
    ticker_date_heading = ""

    for row in reader:
        row = {
            clean(key).lower(): clean(value)
            for key, value in row.items()
            if key is not None
        }

        if event_type == "traffic":
            location = row.get("location", "")
            title = row.get("incidenttype", "")
            details = row.get("description", "")
            category = "traffic"
            start_at = None
            if not title and not details:
                continue
        else:
            location = row.get("location", "")
            section_heading = row.get("sectionheading", "")
            time_heading = row.get("closurebegin", "")

            # The live CSV puts the date heading in sectionHeading, but puts
            # each time-window heading in closureBegin on the closure rows.
            if re.search(r"closures? scheduled for", section_heading, re.IGNORECASE):
                ticker_date_heading = section_heading
                continue

            if not location:
                continue

            title = "Scheduled Road Closure"
            start = time_heading
            end = row.get("closureend", "")
            until = row.get("closeduntil", "")
            impact = row.get("impact", "")

            parsed_start = ticker_schedule_start(
                ticker_date_heading,
                time_heading,
                start,
            )
            start_at = parsed_start.isoformat() if parsed_start else None

            details_parts = [
                f"Scheduled window: {time_heading}" if time_heading else "",
                f"Begins: {start}" if start else "",
                f"Ends: {end}" if end else "",
                f"Through: {until}" if until else "",
                impact,
            ]
            details = " | ".join(value for value in details_parts if value)
            category = "scheduled_closure"

        events.append({
            "id": fingerprint(category, title, location, details),
            "category": category,
            "title": title or "Traffic Alert",
            "location": location,
            "details": details,
            "start_at": start_at,
        })

    if event_type == "closures":
        scheduled = sum(1 for event in events if event.get("start_at"))
        print(f"Official ticker schedule: {scheduled} of {len(events)} closure rows have a confirmed start date/time.")

    return events



def fetch_lexington_news_articles():
    """
    Retrieve recent road-related articles from Lexington's official news API.
    Search terms are deliberately narrow to avoid downloading the entire archive.
    """
    from urllib.parse import urljoin

    articles = {}
    for term in NEWS_SEARCH_TERMS:
        for page in range(NEWS_MAX_PAGES_PER_TERM):
            offset = page * 10
            try:
                response = session.get(
                    NEWS_API_URL,
                    params={
                        "offset": offset,
                        "search": term,
                        "fromDate": "",
                        "toDate": "",
                        "category": "",
                        "type": "",
                        "department": "",
                        "board": "",
                    },
                    timeout=30,
                )
                response.raise_for_status()
                payload = response.json()
                result_block = payload.get("graphqlArticlesSearchWww") or {}
                results = result_block.get("results") or []

                for article in results:
                    path = clean(article.get("path"))
                    if not path:
                        continue

                    categories = [
                        clean(item.get("name")).lower()
                        for item in (article.get("articleCategories") or [])
                        if isinstance(item, dict)
                    ]
                    departments = [
                        clean(item.get("name")).lower()
                        for item in (article.get("department") or [])
                        if isinstance(item, dict)
                    ]
                    searchable = " ".join([
                        clean(article.get("title")),
                        clean(article.get("summary")),
                        " ".join(categories),
                        " ".join(departments),
                    ]).lower()

                    if (
                        "road" not in searchable
                        and "closure" not in searchable
                        and "construction" not in searchable
                    ):
                        continue

                    url = urljoin("https://www.lexingtonky.gov", path)
                    articles[url] = {
                        "title": clean(article.get("title")),
                        "summary": clean(article.get("summary")),
                        "published": clean(
                            article.get("published")
                            or article.get("publishedAt")
                            or article.get("datePublished")
                            or article.get("time")
                        ),
                        "url": url,
                    }

                total = int(result_block.get("pageInfo", {}).get("total") or 0)
                if not results or offset + len(results) >= total:
                    break

            except Exception as error:
                print(f"Lexington news search warning for '{term}': {error}")
                break

    return list(articles.values())


def extract_article_paragraphs(article_url):
    """Fetch an official article and return its readable main-content paragraphs."""
    from bs4 import BeautifulSoup

    response = session.get(article_url, timeout=30)
    response.raise_for_status()
    soup = BeautifulSoup(response.text, "html.parser")

    main = soup.find("main") or soup.find("article") or soup
    paragraphs = []

    for node in main.find_all(["p", "li"]):
        value = clean(node.get_text(" ", strip=True))
        if value and value not in paragraphs:
            paragraphs.append(value)

    return paragraphs


def extract_article_published_date(article_url):
    """Read an article publication date only from explicit page metadata."""
    from bs4 import BeautifulSoup

    try:
        response = session.get(article_url, timeout=30)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
    except Exception:
        return ""

    selectors = [
        ("meta", {"property": "article:published_time"}),
        ("meta", {"property": "og:published_time"}),
        ("meta", {"name": "datePublished"}),
        ("meta", {"name": "pubdate"}),
        ("meta", {"name": "publish_date"}),
        ("time", {"itemprop": "datePublished"}),
    ]
    for tag_name, attrs in selectors:
        tag = soup.find(tag_name, attrs=attrs)
        if tag:
            value = clean(tag.get("content") or tag.get("datetime") or tag.get_text(" ", strip=True))
            if value:
                return value

    # Next.js/JSON-LD pages commonly expose datePublished in structured data.
    for script in soup.find_all("script", type="application/ld+json"):
        raw = script.string or script.get_text()
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            continue

        stack = data if isinstance(data, list) else [data]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                value = clean(item.get("datePublished"))
                if value:
                    return value
                stack.extend(v for v in item.values() if isinstance(v, (dict, list)))
            elif isinstance(item, list):
                stack.extend(item)

    return ""


def normalize_road_name(value):
    value = clean(value).lower()
    value = re.sub(r"\b(road|rd)\b", "road", value)
    value = re.sub(r"\b(street|st)\b", "street", value)
    value = re.sub(r"\b(avenue|ave)\b", "avenue", value)
    value = re.sub(r"\b(drive|dr)\b", "drive", value)
    value = re.sub(r"\b(boulevard|blvd)\b", "boulevard", value)
    value = re.sub(r"\b(lane|ln)\b", "lane", value)
    value = re.sub(r"\b(highway|hwy)\b", "highway", value)
    value = re.sub(r"\b(parkway|pkwy)\b", "parkway", value)
    return re.sub(r"[^a-z0-9 ]", " ", value).strip()


def primary_ticker_road(location):
    """Return the road being closed, not the cross streets in its description."""
    value = clean(location)
    if not value:
        return ""
    # The ticker convention is "Road Name between/at ...".
    value = re.split(r"\s+(?:between|at|from|near)\s+", value, maxsplit=1, flags=re.IGNORECASE)[0]
    return normalize_road_name(value)


def paragraph_confirms_road_closure(paragraph, primary_road):
    """Require the ticker's primary road and closure language in one paragraph."""
    if not primary_road:
        return False
    normalized = normalize_road_name(paragraph)
    road_match = re.search(
        r"(?<![a-z0-9])" + re.escape(primary_road) + r"(?![a-z0-9])",
        normalized,
    )
    if not road_match:
        return False

    # Closure wording must be close to the road mention, not attached to a
    # different road elsewhere in a paragraph describing a detour or project.
    nearby = normalized[max(0, road_match.start() - 90):road_match.end() + 90]
    closure_terms = re.compile(
        r"\b(?:closed|closure|closures|shut|shutdown|closing|close)\b",
        re.IGNORECASE,
    )
    return bool(closure_terms.search(nearby))

def parse_article_closure_start(paragraph, published_value):
    """Return a start only when an exact date and explicit time are stated."""
    month_pattern = (
        r"(January|February|March|April|May|June|July|August|September|October|"
        r"November|December|Jan\.?|Feb\.?|Mar\.?|Apr\.?|Jun\.?|Jul\.?|"
        r"Aug\.?|Sep\.?|Sept\.?|Oct\.?|Nov\.?|Dec\.?)"
    )
    date_match = re.search(
        rf"\b{month_pattern}\s+(\d{{1,2}})(?:,?\s+(\d{{4}}))?\b",
        paragraph, re.IGNORECASE,
    )
    if date_match:
        month_text, day_text, year_text = date_match.groups()
        month_text = month_text.rstrip(".").lower()
        month_lookup = {
            "january": 1, "jan": 1, "february": 2, "feb": 2,
            "march": 3, "mar": 3, "april": 4, "apr": 4,
            "may": 5, "june": 6, "jun": 6, "july": 7, "jul": 7,
            "august": 8, "aug": 8, "september": 9, "sep": 9,
            "sept": 9, "october": 10, "oct": 10, "november": 11,
            "nov": 11, "december": 12, "dec": 12,
        }
        month, day = month_lookup.get(month_text), int(day_text)
        year = int(year_text) if year_text else None
    else:
        numeric = re.search(r"\b(0?[1-9]|1[0-2])[/-](0?[1-9]|[12]\d|3[01])[/-](20\d{2})\b", paragraph)
        if not numeric:
            return None
        month, day, year = map(int, numeric.groups())

    if not year:
        try:
            published = datetime.fromisoformat(clean(published_value).replace("Z", "+00:00"))
            year = published.year
        except (ValueError, TypeError):
            return None

    # Avoid vague phrases such as "the week of Sept. 15" or "early February".
    before_date = paragraph[max(0, (date_match.start() if date_match else 0) - 35):(date_match.start() if date_match else 0)].lower()
    if re.search(r"\b(?:week of|early|mid|late|around|approximately)\s*$", before_date):
        return None

    # Accept both "9 a.m. – 3 p.m." and "9 a.m. – 3" when meridiem is shared.
    time_match = re.search(
        r"\b(\d{1,2})(?::(\d{2}))?\s*(a\.?m\.?|p\.?m\.?)"
        r"\s*(?:-|–|—|to|through)\s*"
        r"(\d{1,2})(?::(\d{2}))?\s*(a\.?m\.?|p\.?m\.?)?\b",
        paragraph, re.IGNORECASE,
    )
    if not time_match:
        return None

    hour = int(time_match.group(1))
    minute = int(time_match.group(2) or 0)
    meridiem = time_match.group(3).lower().replace(".", "")
    if hour < 1 or hour > 12 or minute > 59:
        return None
    if meridiem == "pm" and hour != 12:
        hour += 12
    elif meridiem == "am" and hour == 12:
        hour = 0

    try:
        return datetime(year, month, day, hour, minute, tzinfo=LOCAL_TIMEZONE)
    except ValueError:
        return None

def enrich_closures_from_official_news(closure_events):
    """Enrich ticker rows only from an article explicitly closing the same road."""
    if not closure_events:
        print("No scheduled closure rows to enrich.")
        return closure_events

    articles = fetch_lexington_news_articles()
    print(f"Lexington official news: {len(articles)} relevant articles found.")
    article_details = []

    for article in articles:
        try:
            paragraphs = extract_article_paragraphs(article["url"])
            if not article.get("published"):
                article["published"] = extract_article_published_date(article["url"])
            article_details.append((article, paragraphs))
        except Exception as error:
            print(f"Could not read Lexington article '{article.get('title', '')}': {error}")

    matched_count = 0
    for event in closure_events:
        if event.get("start_at"):
            continue

        primary_road = primary_ticker_road(event.get("location", ""))
        if not primary_road:
            continue

        for article, paragraphs in article_details:
            for paragraph in paragraphs:
                if not paragraph_confirms_road_closure(paragraph, primary_road):
                    continue

                start_time = parse_article_closure_start(
                    paragraph, article.get("published", "")
                )
                if not start_time:
                    continue

                # Never enrich from a date that is already in the past.
                if start_time <= datetime.now(LOCAL_TIMEZONE):
                    continue

                event["start_at"] = start_time.isoformat()
                source_note = (
                    f"Official announcement: {article['title']} "
                    f"({article['url']}) | {paragraph}"
                )
                existing_details = event.get("details", "")
                event["details"] = " | ".join(
                    part for part in [existing_details, source_note] if part
                )
                matched_count += 1
                print(
                    f"Confirmed official closure: {event.get('location', '')} "
                    f"starts {start_time.isoformat()}"
                )
                break
            if event.get("start_at"):
                break

    print(f"Official news matched {matched_count} ticker closures with confirmed future start times.")
    return closure_events

def parse_fire_events(html):
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "html.parser")
    events = []

    for row in soup.find_all("tr"):
        cells = [
            clean(cell.get_text(" ", strip=True))
            for cell in row.find_all(["td", "th"])
        ]

        if len(cells) < 2:
            continue

        combined = " | ".join(cells)

        if not re.search(r"\b\d{3,}\b", combined):
            continue

        title = (
            cells[1]
            if len(cells) > 1
            else "Fire/EMS Incident"
        )
        location = cells[2] if len(cells) > 2 else ""
        details = " | ".join(cells[3:]) if len(cells) > 3 else ""

        event_id = fingerprint(
            "fire_ems", title, location, combined
        )

        events.append({
            "id": event_id,
            "category": "fire_ems",
            "title": title or "Fire/EMS Incident",
            "location": location,
            "details": details,
            "start_at": None,
        })

    return events


def check_closure_reminders(events, reminder_history):
    """
    Send one reminder approximately 24 hours before closure,
    and one reminder during the final hour before closure.

    24-hour window: 24 to 18 hours before start.
    1-hour window: 1 hour before start until the start time.

    Reminders outside these windows are not sent late.
    """

    now = datetime.now(LOCAL_TIMEZONE)

    sent_count = 0
    failed_count = 0
    skipped_count = 0

    for event in events:
        if event["category"] != "scheduled_closure":
            continue

        start_value = event.get("start_at")

        if not start_value:
            skipped_count += 1
            continue

        try:
            start_time = datetime.fromisoformat(start_value)

            if start_time.tzinfo is None:
                start_time = start_time.replace(
                    tzinfo=LOCAL_TIMEZONE
                )

            start_time = start_time.astimezone(LOCAL_TIMEZONE)

        except (ValueError, TypeError):
            skipped_count += 1
            continue

        time_until = start_time - now

        if time_until <= timedelta(0):
            continue

        hours_until = time_until.total_seconds() / 3600

        reminder_type = None

        if 18 <= hours_until <= 24:
            reminder_type = "24h"

        elif 0 < hours_until <= 1:
            reminder_type = "1h"

        if not reminder_type:
            continue

        # Stable reminder identity, independent of changing
        # closure detail text.
        reminder_id = fingerprint(
            "closure_reminder",
            event["title"],
            event["location"],
            reminder_type,
        )

        if reminder_id in reminder_history:
            continue

        if reminder_type == "24h":
            title = "Road Closure Tomorrow"
            prefix = "Scheduled road closure in approximately 24 hours."
        else:
            title = "Road Closure in 1 Hour"
            prefix = "Scheduled road closure begins in approximately 1 hour."

        formatted_start = start_time.strftime(
            "%A, %B %d at %I:%M %p"
        ).replace(" 0", " ")

        body_parts = [
            prefix,
            event.get("location", ""),
            f"Start: {formatted_start} Eastern Time",
            event.get("details", ""),
        ]

        body = " | ".join(
            part for part in body_parts if part
        )

        try:
            send_notification(
                "traffic_alerts",
                title,
                body,
                reminder_id,
                "scheduled_closure_reminder",
            )

            reminder_history[reminder_id] = (
                datetime.now(timezone.utc).isoformat()
            )

            sent_count += 1

        except Exception as error:
            failed_count += 1

            print(
                f"Closure reminder failed for "
                f"{event.get('location', 'unknown location')}. "
                f"It will be retried while the reminder window "
                f"remains open: {error}"
            )

    print(
        f"Closure reminders: {sent_count} sent; "
        f"{failed_count} failed and eligible for retry; "
        f"{skipped_count} closures had no confirmed start time."
    )

    return reminder_history



# Statewide Kentucky interstate monitoring. Twenty-four small bounding boxes
# keep each TomTom request below its 10,000 km² maximum. A 12-hour scan
# cadence uses approximately 1,440 requests/month (24 x 2 x 30), leaving
# room under the free 2,500-request monthly allowance for other usage.
TOMTOM_INCIDENTS_URL = "https://api.tomtom.com/traffic/services/5/incidentDetails"
INTERSTATE_SCAN_INTERVAL = timedelta(hours=12)
KY_BOUNDS = (-89.60, 36.49, -81.96, 39.15)  # min lon, min lat, max lon, max lat
INTERSTATE_ROADS = {
    "I-24", "I-64", "I-65", "I-69", "I-71", "I-75",
    "I-165", "I-169", "I-264", "I-265", "I-275", "I-471",
}
TOMTOM_ICON_LABELS = {
    1: "Accident", 2: "Fog", 3: "Hazardous road conditions",
    4: "Rain", 5: "Ice", 6: "Heavy congestion",
    7: "Lane closure", 8: "Road closure", 9: "Road works",
    10: "High winds", 11: "Flooding", 14: "Disabled vehicle",
}

def _ky_bbox_tiles():
    min_lon, min_lat, max_lon, max_lat = KY_BOUNDS
    cols, rows = 6, 4
    lon_step = (max_lon - min_lon) / cols
    lat_step = (max_lat - min_lat) / rows
    tiles = []
    for row in range(rows):
        for col in range(cols):
            west = min_lon + col * lon_step
            east = min_lon + (col + 1) * lon_step
            south = min_lat + row * lat_step
            north = min_lat + (row + 1) * lat_step
            tiles.append((west, south, east, north))
    return tiles

def _normalize_interstate(value):
    """Normalize common TomTom/KY road-name formats for exact route matching."""
    text = clean(value).upper()
    text = text.replace("INTERSTATE", "I")
    text = re.sub(r"\bI\s*[- ]?\s*(\d{1,3})\b", r"I-\1", text)
    return text


def _matching_interstates(properties):
    """Return only known Kentucky interstate numbers present in incident metadata."""
    candidates = []
    road_numbers = properties.get("roadNumbers") or []
    if isinstance(road_numbers, str):
        road_numbers = [road_numbers]
    if isinstance(road_numbers, (list, tuple, set)):
        candidates.extend(str(value) for value in road_numbers if value)

    for key in ("from", "to"):
        value = properties.get(key)
        if value:
            candidates.append(str(value))

    events = properties.get("events") or []
    if isinstance(events, dict):
        events = [events]
    if isinstance(events, list):
        for event in events:
            if isinstance(event, dict):
                description = event.get("description")
                if description:
                    candidates.append(str(description))

    haystack = " | ".join(_normalize_interstate(value) for value in candidates)
    matches = []
    for road in INTERSTATE_ROADS:
        # Match a complete route token (e.g. I-75), not a partial number.
        if re.search(rf"(?<![A-Z0-9]){re.escape(road)}(?!\d)", haystack):
            matches.append(road)
    return sorted(matches)


def _extract_interstate_direction(properties):
    """Return a direction only when TomTom explicitly includes one."""
    candidates = []

    for key in ("roadNumbers", "from", "to"):
        value = properties.get(key)
        if isinstance(value, (list, tuple, set)):
            candidates.extend(str(item) for item in value if item)
        elif value:
            candidates.append(str(value))

    events = properties.get("events") or []
    if isinstance(events, dict):
        events = [events]
    if isinstance(events, list):
        candidates.extend(
            str(item.get("description", ""))
            for item in events
            if isinstance(item, dict) and item.get("description")
        )

    directions = set()
    full_word_map = {
        "northbound": "Northbound",
        "southbound": "Southbound",
        "eastbound": "Eastbound",
        "westbound": "Westbound",
    }
    short_map = {
        "N": "Northbound", "NB": "Northbound",
        "S": "Southbound", "SB": "Southbound",
        "E": "Eastbound", "EB": "Eastbound",
        "W": "Westbound", "WB": "Westbound",
    }

    for candidate in candidates:
        text = clean(candidate)
        lowered = text.lower()
        for token, direction in full_word_map.items():
            if re.search(rf"\b{token}\b", lowered):
                directions.add(direction)

        # Accept compact compass suffixes only when attached to a known
        # interstate reference, such as "I-75 S" or "I-75 NB".
        normalized = _normalize_interstate(text)
        for road in INTERSTATE_ROADS:
            match = re.search(
                rf"(?<![A-Z0-9]){re.escape(road)}\s+(N|S|E|W|NB|SB|EB|WB)\b",
                normalized,
            )
            if match:
                directions.add(short_map[match.group(1)])

    # Conflicting metadata is not enough to state a reliable direction.
    return next(iter(directions)) if len(directions) == 1 else ""


def _format_report_count(value):
    """Format a TomTom report count without inventing a value."""
    try:
        count = int(value)
    except (TypeError, ValueError):
        return ""
    return f"Reports: {count}" if count > 0 else ""


def fetch_kentucky_interstate_events():
    api_key = os.environ.get("TOMTOM_API_KEY", "").strip()
    if not api_key:
        print("TomTom interstate scan skipped: TOMTOM_API_KEY is not configured.")
        return None

    # Request the road, direction, incident, and report metadata used below.
    fields = (
        "{incidents{type,geometry{type,coordinates},properties{"
        "id,iconCategory,events{description,code,iconCategory},"
        "startTime,endTime,from,to,length,delay,roadNumbers,timeValidity,"
        "probabilityOfOccurrence,numberOfReports,lastReportTime}}}"
    )

    found = {}
    tiles = _ky_bbox_tiles()
    total_raw = 0
    metadata_count = 0
    road_samples = []
    print(f"TomTom statewide scan: checking {len(tiles)} Kentucky coverage tiles.")

    for index, (west, south, east, north) in enumerate(tiles, start=1):
        response = session.get(
            TOMTOM_INCIDENTS_URL,
            params={
                "key": api_key,
                "bbox": f"{west:.5f},{south:.5f},{east:.5f},{north:.5f}",
                "fields": fields,
                "language": "en-US",
                "t": "-1",
                "timeValidityFilter": "present",
            },
            timeout=30,
        )
        response.raise_for_status()
        payload = response.json()
        incidents = payload.get("incidents", []) if isinstance(payload, dict) else []
        total_raw += len(incidents)

        for incident in incidents:
            props = incident.get("properties") or {}
            if props.get("roadNumbers"):
                metadata_count += 1
                if len(road_samples) < 5:
                    road_samples.append(clean(props.get("roadNumbers")))

            roads = _matching_interstates(props)
            if not roads:
                continue

            icon = props.get("iconCategory")
            try:
                icon = int(icon)
            except (TypeError, ValueError):
                icon = 0
            incident_label = TOMTOM_ICON_LABELS.get(icon, "Traffic incident")
            direction = _extract_interstate_direction(props)

            events = props.get("events") or []
            if isinstance(events, dict):
                events = [events]
            event_text = "; ".join(
                clean(item.get("description", ""))
                for item in events
                if isinstance(item, dict) and item.get("description")
            )

            road_text = ", ".join(roads)
            from_text = clean(props.get("from", ""))
            to_text = clean(props.get("to", ""))
            route_title = " / ".join(roads)
            if len(roads) == 1:
                route_title = roads[0]
            if direction:
                title = f"{route_title} {direction}: {incident_label}"
            else:
                title = f"{route_title}: {incident_label}"

            location = from_text or to_text or road_text
            details_parts = []
            if direction:
                details_parts.append(direction)
            if from_text and from_text != location:
                details_parts.append(f"From: {from_text}")
            if to_text and to_text != location and to_text != from_text:
                details_parts.append(f"To: {to_text}")
            if event_text:
                details_parts.append(event_text)
            report_text = _format_report_count(props.get("numberOfReports"))
            if report_text:
                details_parts.append(report_text)

            details = " | ".join(dict.fromkeys(
                part for part in details_parts if part
            ))
            if not details:
                details = "TomTom traffic incident reported on " + road_text

            # Prefer TomTom's stable incident ID. Geometry remains the fallback
            # for responses that do not include an ID, preserving tile dedupe.
            raw_id = clean(
                props.get("id")
                or json.dumps(incident.get("geometry", {}), sort_keys=True)
            )
            event_id = "tomtom-ky-" + hashlib.sha256(
                raw_id.encode("utf-8")
            ).hexdigest()

            found[event_id] = {
                "id": event_id,
                "category": "interstate_traffic",
                "title": title,
                "location": location,
                "details": details,
                "start_at": props.get("startTime"),
            }

        print(
            f"  Tile {index}/{len(tiles)}: {len(incidents)} raw incidents; "
            f"{len(found)} matching interstate events so far."
        )

    print(
        f"TomTom road metadata: {metadata_count} of {total_raw} incidents "
        f"included roadNumbers; sample: {road_samples[:3]}"
    )
    print(
        f"TomTom statewide scan complete: {len(found)} Kentucky interstate incidents matched."
    )
    return list(found.values())


def main():
    initialize_firebase()

    print("LEX SIGNAL alert engine starting...")

    current_events = []
    closure_events = []
    previous_state = load_state() or {}
    interstate_scan_time = previous_state.get("last_interstate_scan")
    interstate_due = True
    if interstate_scan_time:
        try:
            last_scan = datetime.fromisoformat(interstate_scan_time)
            if last_scan.tzinfo is None:
                last_scan = last_scan.replace(tzinfo=timezone.utc)
            interstate_due = datetime.now(timezone.utc) - last_scan >= INTERSTATE_SCAN_INTERVAL
        except ValueError:
            interstate_due = True

    interstate_scan_succeeded = False
    interstate_baseline_ids = set()
    if interstate_due:
        try:
            interstate_events = fetch_kentucky_interstate_events()
            if interstate_events is not None:
                interstate_scan_succeeded = True
                if not previous_state.get("interstate_baseline_done"):
                    interstate_baseline_ids = {event["id"] for event in interstate_events}
                    print("Initial Kentucky interstate baseline established; existing incidents will not trigger a notification.")
                    previous_state["interstate_baseline_done"] = True
                else:
                    current_events.extend(interstate_events)
        except Exception as error:
            print(f"Kentucky interstate scan error: {error}. It will retry on the next workflow run.")
    else:
        print("Kentucky interstate scan skipped: 12-hour scan interval has not elapsed.")

    try:
        traffic_events = parse_csv_events(
            INCIDENTS_URL, "traffic"
        )
        current_events.extend(traffic_events)
        print("Traffic incidents feed checked.")

    except Exception as error:
        print(f"Traffic feed error: {error}")

    try:
        closure_events = parse_csv_events(
            CLOSURES_URL, "closures"
        )
        current_events.extend(closure_events)
        print("Scheduled closures feed checked.")

    except Exception as error:
        print(f"Closure feed error: {error}")

    try:
        fire_html = fetch_text(FIRE_URL)
        fire_events = parse_fire_events(fire_html)
        current_events.extend(fire_events)
        print("Fire/EMS feed checked.")

    except Exception as error:
        print(f"Fire/EMS feed error: {error}")

    if not current_events and not interstate_scan_succeeded:
        print("No events retrieved. Existing state preserved.")
        return

    current_ids = {
        event["id"] for event in current_events
    }

    if not previous_state:
        previously_seen = set()
        reminder_history = {}

        # First run establishes a baseline without sending
        # historical event notifications.
        baseline_mode = True

    else:
        previously_seen = set(
            previous_state.get("seen", [])
        )

        reminder_history = dict(
            previous_state.get("reminders", {})
        )

        baseline_mode = False

    # On the first successful statewide scan, seed existing interstate
    # incidents into the seen set instead of sending a burst of old alerts.
    previously_seen.update(interstate_baseline_ids)

    if baseline_mode:
        successfully_sent_ids = set()

        print(
            f"Initial baseline: {len(current_ids)} events. "
            "No historical event notifications sent."
        )

    else:
        new_events = [
            event for event in current_events
            if event["id"] not in previously_seen
        ]

        successfully_sent_ids = set()

        for event in new_events:
            title = event["title"]
            location = event["location"]
            details = event["details"]

            body_parts = [
                part for part in [location, details] if part
            ]

            body = (
                " — ".join(body_parts)
                or "A new event has been reported."
            )

            if event["category"] == "fire_ems":
                topic = "fire_ems"
            else:
                topic = "traffic_alerts"

            try:
                send_notification(
                    topic,
                    title,
                    body,
                    event["id"],
                    event["category"],
                )

                successfully_sent_ids.add(event["id"])

            except Exception as error:
                print(
                    f"Notification failed for {title}. "
                    f"It will be retried on the next check: {error}"
                )

    # Check reminders on every successful run, even when
    # there are no new traffic or Fire/EMS events.
    reminder_history = check_closure_reminders(
        closure_events,
        reminder_history,
    )

    if baseline_mode:
        updated_ids = current_ids
    else:
        # Only successfully sent new events are marked as seen.
        # Failed notifications remain eligible for retry.
        updated_ids = previously_seen | successfully_sent_ids

    next_state = dict(previous_state)
    next_state.update({
        "seen": sorted(updated_ids | interstate_baseline_ids),
        "reminders": reminder_history,
        "updated": datetime.now(timezone.utc).isoformat(),
    })
    if interstate_scan_succeeded:
        next_state["last_interstate_scan"] = datetime.now(timezone.utc).isoformat()
    save_state(next_state)

    if not baseline_mode:
        failed_count = (
            len(new_events) - len(successfully_sent_ids)
        )

        print(
            f"Check complete. Found {len(current_events)} events; "
            f"{len(new_events)} were new; "
            f"{len(successfully_sent_ids)} sent successfully; "
            f"{failed_count} will be retried."
        )


if __name__ == "__main__":
    main()
