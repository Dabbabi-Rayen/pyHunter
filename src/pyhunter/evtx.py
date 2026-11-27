"""Windows Security EVTX parser for Remote Desktop authentication events."""
from __future__ import annotations

from datetime import datetime, timezone
from xml.etree import ElementTree

from Evtx.Evtx import Evtx

from .models import Event


def _data(record: ElementTree.Element, name: str) -> str | None:
    for element in record.iter():
        if element.tag.rsplit("}", 1)[-1] == "Data" and element.get("Name") == name:
            return element.text
    return None


def parse_record_xml(xml: str) -> Event | None:
    root = ElementTree.fromstring(xml)
    event_id = next(
        (element.text for element in root.iter()
         if element.tag.rsplit("}", 1)[-1] == "EventID"),
        None,
    )
    if event_id not in {"4624", "4625"} or _data(root, "LogonType") != "10":
        return None
    time_created = next(
        (element.get("SystemTime") for element in root.iter()
         if element.tag.rsplit("}", 1)[-1] == "TimeCreated"),
        None,
    )
    if not time_created:
        raise ValueError("EVTX authentication event has no SystemTime")
    timestamp = datetime.fromisoformat(time_created.replace("Z", "+00:00")).astimezone(
        timezone.utc
    )
    ip = _data(root, "IpAddress")
    port = _data(root, "IpPort")
    return Event(
        ts=timestamp,
        source="evtx",
        kind="auth_success" if event_id == "4624" else "auth_failure",
        src_ip=ip if ip and ip != "-" else None,
        src_port=int(port) if port and port.isdigit() else None,
        user=_data(root, "TargetUserName"),
        raw=xml,
        extra={"event_id": int(event_id), "logon_type": 10, "method": "rdp"},
    )


def parse_file(path: str) -> list[Event]:
    events = []
    with Evtx(path) as log:
        for record in log.records():
            event = parse_record_xml(record.xml())
            if event:
                events.append(event)
    return sorted(events, key=lambda event: event.ts)
