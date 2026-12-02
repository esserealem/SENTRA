from datetime import datetime


REQUIRED_FIELDS = [
    "event_id",
    "timestamp",
    "employee_id",
    "facility_id",
    "access_point",
    "event_type",
    "result",
    "restricted_area",
]


def validate_event(event):
    for field in REQUIRED_FIELDS:
        value = event.get(field)

        if not isinstance(value, str) or not value.strip():
            return None, f"Missing or invalid field: {field}"

    if None in event:
        return None, "Unexpected extra columns"

    try:
        timestamp = datetime.strptime(
            event["timestamp"].strip(),
            "%Y-%m-%d %H:%M:%S"
        )
    except ValueError:
        return None, "Invalid timestamp"

    result = event["result"].strip().upper()

    if result not in ("GRANTED", "DENIED"):
        return None, "Invalid access result"

    event_type = event["event_type"].strip().upper()

    if event_type not in ("CARD_SCAN", "LOGIN"):
        return None, "Unsupported event type"

    employee_id = event["employee_id"].strip()
    account_id = event.get("account_id")

    if event_type == "LOGIN":
        if not isinstance(account_id, str) or not account_id.strip():
            return None, "Missing digital account ID"

        account_id = account_id.strip()

        if employee_id.upper().startswith("UNRESOLVED:"):
            if employee_id != f"UNRESOLVED:{account_id}":
                return None, "Invalid unresolved identity"

    else:
        account_id = None

        if employee_id.upper().startswith("UNRESOLVED:"):
            return None, "Invalid physical identity"

    restricted = event["restricted_area"].strip().lower()

    if restricted not in ("true", "false"):
        return None, "Invalid restricted_area value"

    normalized_event = {
        "account_id": account_id,
        "event_id": event["event_id"].strip(),
        "timestamp": timestamp.isoformat(sep=" "),
        "employee_id": event["employee_id"].strip(),
        "facility_id": event["facility_id"].strip(),
        "access_point": event["access_point"].strip(),
        "event_type": event_type,
        "result": result,
        "restricted_area": int(restricted == "true"),
    }

    return normalized_event, None


def validate_events(events):
    valid_events = []
    rejected_events = []

    for event in events:
        normalized_event, error = validate_event(event)

        if error:
            rejected_events.append({
                "event": event,
                "error": error
            })
        else:
            valid_events.append(normalized_event)

    return valid_events, rejected_events