"""Export review candidates from the pinned public Windows XML logs."""
import csv
import hashlib
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

from import_splunk import ROOT, fetch

FIELDS = """source_file source_id source_event record_id timestamp_utc host_id provider event_id
image parent_image command_line logon_type user_alias suspicion_reason rule_id
rule_version reviewer_verdict""".split()


def alias(value):
    if value and value != "-":
        return hashlib.sha256(value.casefold().encode()).hexdigest()[:16]


def classify(provider, event, data):
    if provider == "Microsoft-Windows-Security-Auditing" and event == "4624" and data.get("LogonType") == "10":
        return "Remote interactive logon; check authorization", "REMOTE-LOGON"
    if provider == "Microsoft-Windows-Sysmon" and event == "1":
        parent = data.get("ParentImage", "").lower().split(chr(92))[-1]
        child = data.get("Image", "").lower().split(chr(92))[-1]
        if parent in {"computerdefaults.exe", "fodhelper.exe", "slui.exe"} and child in {"cmd.exe", "powershell.exe", "pwsh.exe"}:
            return "Elevation-related Windows utility started a shell; inspect process tree", "ELEVATION-CHILD"
    return None, None


def rows(source):
    url = source["content_url"]
    blob = fetch(url)
    if hashlib.sha256(blob).hexdigest() != source["sha256"]:
        raise ValueError(f"Digest mismatch: {url}")
    count = 0
    for count, match in enumerate(re.finditer(rb"<Event\b[^>]*>.*?</Event>", blob, re.S), 1):
        xml = ElementTree.fromstring(match.group())
        system = xml.find("{*}System")
        data = {d.get("Name"): d.text or "" for d in xml.findall("{*}EventData/{*}Data")}
        event = system.findtext("{*}EventID")
        provider = system.find("{*}Provider").get("Name")
        timestamp = system.find("{*}TimeCreated").get("SystemTime")
        if not timestamp.endswith(("Z", "+00:00")):
            raise ValueError(f"Unexpected time zone in {url}")
        reason, rule = classify(provider, event, data)
        yield dict(source_file=source["source_url"], source_id=source["source_id"], source_event=count,
                   record_id=system.findtext("{*}EventRecordID"), timestamp_utc=timestamp,
                   host_id=alias(system.findtext("{*}Computer")), provider=provider, event_id=event,
                   image=data.get("Image") or data.get("NewProcessName"),
                   parent_image=data.get("ParentImage") or data.get("ParentProcessName"),
                   command_line=data.get("CommandLine"), logon_type=data.get("LogonType"),
                   user_alias=alias(data.get("User") or data.get("TargetUserName") or data.get("SubjectUserName")),
                   suspicion_reason=reason, rule_id=rule, rule_version="1" if rule else None,
                   reviewer_verdict=None)
    if count != int(source["events"]):
        raise ValueError(f"Unexpected record count in {url}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New CSV path; existing review work is preserved")
    output = parser.parse_args().output
    if output.exists():
        parser.error("Choose a new output file")
    with TemporaryDirectory(dir=output.parent) as temp:
        staged = Path(temp) / "evidence.csv"
        with staged.open("w", newline="", encoding="utf-8") as dest, (ROOT / "sources.csv").open() as src:
            writer = csv.DictWriter(dest, fieldnames=FIELDS)
            writer.writeheader()
            for source in csv.DictReader(src):
                writer.writerows(rows(source))
        import os
        os.link(staged, output)


if __name__ == "__main__":
    main()
