
import xml.etree.ElementTree as ET


def parse_event(xml_data):

    try:
        root = ET.fromstring(xml_data)

        system = root.find("{*}System")
        event_data = root.find("{*}EventData")

        if system is None:
            return None

        event_id = int(
            system.findtext("{*}EventID", "0")
        )

        record_id = system.findtext(
            "{*}EventRecordID", "0"
        )

        time_node = system.find("{*}TimeCreated")

        timestamp = (
            time_node.attrib.get("SystemTime")
            if time_node is not None else None
        )

        if not timestamp:
            return None

        fields = {}

        if event_data is not None:
            for item in event_data.findall("{*}Data"):

                name = item.attrib.get("Name")

                if name:
                    fields[name] = item.text or ""

        event_type = {
            4624: "SUCCESSFUL_LOGIN",
            4625: "FAILED_LOGIN"
        }.get(event_id, "UNKNOWN")

        username = fields.get("TargetUserName", "").strip()
        domain = fields.get("TargetDomainName", "").strip()
        if username.casefold() in ("", "-", "unknown", "n/a"):
            sid = fields.get("TargetUserSid", "").strip()
            if sid.startswith("S-1-") and sid != "S-1-0-0":
                username = sid
        elif event_id == 4625 and domain not in ("", "-") and "\\" not in username and "@" not in username:
            username = f"{domain}\\{username}"
        return {
            "record_id": str(record_id),
            "timestamp": timestamp,
            "event_id": event_id,
            "event_type": event_type,
            "username": username or "Unknown",
            "ip_address": fields.get(
                "IpAddress", "Unknown"
            ),
            "workstation": fields.get(
                "WorkstationName", "Unknown"
            )
        }

    except (ET.ParseError, AttributeError, ValueError):
        return None


def parse_events(xml_logs):

    results = []

    for xml_data in xml_logs:

        event = parse_event(xml_data)

        if event:
            results.append(event)

    return results
