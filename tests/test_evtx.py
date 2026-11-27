from pyhunter.evtx import parse_record_xml
from pyhunter.detect import detect_threshold
from pyhunter.rules import load_rules


def record(event_id: int, timestamp: str = "2026-11-09T18:00:00.000Z") -> str:
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>{event_id}</EventID><TimeCreated SystemTime="{timestamp}"/></System>
      <EventData>
        <Data Name="TargetUserName">alice</Data>
        <Data Name="IpAddress">10.0.0.9</Data>
        <Data Name="IpPort">3389</Data>
        <Data Name="LogonType">10</Data>
      </EventData>
    </Event>"""


def test_rdp_failure_record_is_normalized():
    event = parse_record_xml(record(4625))
    assert event is not None
    assert event.source == "evtx"
    assert event.kind == "auth_failure"
    assert event.src_ip == "10.0.0.9"
    assert event.extra["method"] == "rdp"


def test_non_rdp_and_irrelevant_events_are_ignored():
    assert parse_record_xml(record(4624).replace("<Data Name=\"LogonType\">10", "<Data Name=\"LogonType\">3")) is None
    assert parse_record_xml(record(4776)) is None


def test_rdp_rule_detects_burst():
    rule = load_rules("rules/rdp.yaml")[0]
    events = [parse_record_xml(record(4625, f"2026-11-09T18:00:{i:02d}.000Z")) for i in range(10)]
    assert len(detect_threshold([event for event in events if event], rule)) == 1
