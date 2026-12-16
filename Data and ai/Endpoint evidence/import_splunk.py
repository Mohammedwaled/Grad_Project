"""Build an offline, metadata-only projection of pinned Splunk Attack Data logs."""
import csv
import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent
COMMIT = "1ab5319331778dda9070637eb5221225dfec853b"
RAW = f"https://raw.githubusercontent.com/splunk/attack_data/{COMMIT}/"
MEDIA = f"https://media.githubusercontent.com/media/splunk/attack_data/{COMMIT}/"
GROUPS = {
    "T1021.001": ["rdp_session_established/4624_10_logon.log",
                  "execution_from_rdp_share/execution_from_rdp_share.log",
                  "mstsc_rdp_cmd/mstsc_sysmon.log"],
    "T1021.002": ["impacket_smbexec/windows_security_xml.log", "impacket_wmiexec/windows_security_xml.log",
                  "executable_in_share/windows_security_xml.log", "atomic_red_team/windows-security-xml.log",
                  "atomic_red_team/windows-sysmon.log"],
    "T1548.002": ["computerdefaults_spawn_proc/computerdefaults_process.log",
                  "ssa_eventvwr/windows-sysmon-registry.log", "uac_behavior/uac_behavior_sysmon.log",
                  "atomic_red_team/windows-sysmon.log", "slui/windows-sysmon.log"],
}


def fetch(url):
    with urlopen(url, timeout=60) as response:
        return response.read()


def write(path, rows):
    with path.open("w", encoding="utf8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main():
    sources, events = [], []
    for technique, logs in GROUPS.items():
        for log in logs:
            path = f"datasets/attack_techniques/{technique}/{log}"
            pointer = fetch(RAW + path).decode()
            digest = re.search(r"oid sha256:([0-9a-f]{64})", pointer)[1]
            blob = fetch(MEDIA + path)
            if hashlib.sha256(blob).hexdigest() != digest:
                raise ValueError(f"Checksum mismatch: {path}")
            source_id = digest[:16]
            records = re.findall(rb"<Event\b[^>]*>.*?</Event>", blob, re.S)
            if not records or len(records) != blob.count(b"</Event>"):
                raise ValueError(f"Unexpected log format: {path}")
            for index, record in enumerate(records, 1):
                system = ET.fromstring(record).find("{*}System")
                host = system.findtext("{*}Computer", default="")
                events.append(dict(source_id=source_id, source_event=index,
                                   timestamp=system.find("{*}TimeCreated").attrib["SystemTime"],
                                   provider=system.find("{*}Provider").attrib["Name"],
                                   channel=system.findtext("{*}Channel"),
                                   event_id=int(system.findtext("{*}EventID")),
                                   record_id=system.findtext("{*}EventRecordID"),
                                   host_hash=hashlib.sha256(host.lower().encode()).hexdigest()[:16] if host else ""))
            sources.append(dict(source_id=source_id, technique=technique,
                                scenario="Lateral Movement" if technique.startswith("T1021.") else "Privilege Escalation",
                                label_scope="source scenario", events=len(records), sha256=digest,
                                source_url=RAW + path, content_url=MEDIA + path))
    with TemporaryDirectory(dir=ROOT) as temp:
        stage = Path(temp)
        write(stage / "events.csv", events)
        write(stage / "sources.csv", sources)
        (stage / "LICENSE.txt").write_bytes(fetch(RAW + "LICENSE"))
        for file in stage.iterdir():
            file.replace(ROOT / file.name)
    print(f"{len(events)} event observations from {len(sources)} source logs")


if __name__ == "__main__":
    main()
