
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
            start_at = None

            if not title and not details:
                continue

        else:
            location = row.get("location", "")
            title = (
                row.get("sectionheading", "")
                or "Scheduled Road Closure"
            )

            start = row.get("closurebegin", "")
            end = row.get("closureend", "")
            until = row.get("closeduntil", "")
            impact = row.get("impact", "")

            parsed_start = parse_closure_start(start)

            start_at = (
                parsed_start.isoformat()
                if parsed_start
                else None
            )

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
            "id": fingerprint(
                category, title, location, details
            ),
            "category": category,
            "title": title or "Traffic Alert",
            "location": location,
            "details": details,
            "start_at": start_at,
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


def main():
    initialize_firebase()

    print("LEX SIGNAL alert engine starting...")

    current_events = []
    closure_events = []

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

    if not current_events:
        print("No events retrieved. Existing state preserved.")
        return

    previous_state = load_state()

    current_ids = {
        event["id"] for event in current_events
    }

    if previous_state is None:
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

    save_state({
        "seen": sorted(updated_ids),
        "reminders": reminder_history,
        "updated": datetime.now(timezone.utc).isoformat(),
    })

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
