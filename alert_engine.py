
import csv
import hashlib
import io
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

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

STATE_FILE = Path("state.json")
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


def parse_csv_events(url, event_type):
    text = fetch_text(url)
    reader = csv.DictReader(io.StringIO(text))
    events = []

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

            if not title and not details:
                continue

        else:
            location = row.get("location", "")
            title = row.get("sectionheading", "") or "Scheduled Road Closure"
            start = row.get("closurebegin", "")
            end = row.get("closureend", "")
            until = row.get("closeduntil", "")
            impact = row.get("impact", "")

            details = " | ".join(
                value for value in [
                    f"Begins: {start}" if start else "",
                    f"Ends: {end}" if end else "",
                    f"Closed until: {until}" if until else "",
                    impact,
                ] if value
            )
            category = "scheduled_closure"

            if not location and not details:
                continue

        events.append({
            "id": fingerprint(category, title, location, details),
            "category": category,
            "title": title or "Traffic Alert",
            "location": location,
            "details": details,
        })

    return events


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

        title = cells[1] if len(cells) > 1 else "Fire/EMS Incident"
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
        })

    return events


def main():
    initialize_firebase()

    print("LEX SIGNAL alert engine starting...")

    current_events = []

    try:
        current_events.extend(
            parse_csv_events(INCIDENTS_URL, "traffic")
        )
        print("Traffic incidents feed checked.")
    except Exception as error:
        print(f"Traffic feed error: {error}")

    try:
        current_events.extend(
            parse_csv_events(CLOSURES_URL, "closures")
        )
        print("Scheduled closures feed checked.")
    except Exception as error:
        print(f"Closure feed error: {error}")

    try:
        fire_html = fetch_text(FIRE_URL)
        current_events.extend(parse_fire_events(fire_html))
        print("Fire/EMS feed checked.")
    except Exception as error:
        print(f"Fire/EMS feed error: {error}")

    if not current_events:
        print("No events retrieved. Existing state preserved.")
        return

    previous_state = load_state()

    current_ids = {
        event["id"] for event in current_events
    }

    if previous_state is None:
        save_state({
            "seen": sorted(current_ids),
            "updated": datetime.now(timezone.utc).isoformat(),
        })
        print(
            f"Initial baseline saved: {len(current_ids)} events. "
            "No historical notifications sent."
        )
        return

    previously_seen = set(previous_state.get("seen", []))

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
        body = " — ".join(body_parts) or "A new event has been reported."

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

    # Only successfully sent new events are marked as seen.
    # Failed notifications remain eligible for the next run.
    updated_ids = previously_seen | successfully_sent_ids

    save_state({
        "seen": sorted(updated_ids),
        "updated": datetime.now(timezone.utc).isoformat(),
    })

    failed_count = len(new_events) - len(successfully_sent_ids)

    print(
        f"Check complete. Found {len(current_events)} events; "
        f"{len(new_events)} were new; "
        f"{len(successfully_sent_ids)} sent successfully; "
        f"{failed_count} will be retried."
    )


if __name__ == "__main__":
    main()
