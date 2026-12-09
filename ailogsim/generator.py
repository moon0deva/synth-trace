"""Generate synthetic, clearly labelled log events for a teaching scenario.

Scenario ("spoofed_invoice"): a spoofed email with an attachment leads a user to
launch a script host, which writes a temp file, sets a registry value and makes
an outbound connection; the EDR raises an alert. Benign noise and one benign
admin-script "decoy" are mixed in so that detection is not trivial.

Only log LINES are produced. No script, payload or malware is created.
"""
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone

HOST = "OFFICE-PC-014"
USER = "COMPANY\\employee"
MAILBOX = "employee@company.example"
HOST_IP = "192.168.1.45"
DOC_IP = "198.51.100.24"  # RFC 5737 documentation range (TEST-NET-2)
NOISE_IPS = ["203.0.113.10", "203.0.113.77", "192.0.2.15"]  # documentation ranges
DEFAULT_START = "2026-11-18T09:14:07Z"


def _hash(name):
    """Deterministic fake hash. It is NOT the hash of any real file."""
    return hashlib.sha256(("synthetic:" + name).encode()).hexdigest()


def _guid(n):
    return "{SIM-GUID-%04d}" % n


def _fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_ts(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ" if "." in text else "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _ev(base, offset, source, event_id, label, fields, host=HOST, user=USER):
    return {
        "ts": _fmt(base + timedelta(seconds=offset)),
        "source": source,
        "event_id": event_id,
        "host": host,
        "user": user,
        "label": label,  # ground truth for evaluation only; analyzers must ignore it
        "synthetic": True,
        "fields": fields,
    }


def scenario_events(base):
    g = _guid(1)
    wsh = "C:\\Windows\\System32\\wscript.exe"
    return [
        _ev(base, 0, "email", None, "malicious_sim", {
            "action": "delivered", "from": "finance@partner.example", "to": MAILBOX,
            "subject": "Invoice 4471", "attachment": "invoice.docx",
            "spf": "fail", "dkim": "none", "dmarc": "fail"}),
        _ev(base, 235.0, "security", 4688, "malicious_sim", {
            "NewProcessName": wsh, "ParentProcessName": "C:\\Windows\\explorer.exe",
            "CommandLine": "wscript.exe <path placeholder>"}),
        _ev(base, 235.114, "sysmon", 1, "malicious_sim", {
            "ProcessGuid": g, "Image": wsh, "ParentImage": "C:\\Windows\\explorer.exe",
            "IntegrityLevel": "Medium", "Hashes": "SHA256=" + _hash("wscript-sim")}),
        _ev(base, 248.402, "sysmon", 11, "malicious_sim", {
            "ProcessGuid": g, "Image": wsh,
            "TargetFilename": "C:\\Users\\employee\\AppData\\Local\\Temp\\invoice.tmp"}),
        _ev(base, 280.236, "sysmon", 13, "malicious_sim", {
            "ProcessGuid": g, "Image": wsh, "EventType": "SetValue",
            "TargetObject": "HKU\\<SID>\\Software\\Example\\Settings", "Details": "<omitted>"}),
        _ev(base, 364.870, "sysmon", 3, "malicious_sim", {
            "ProcessGuid": g, "Image": wsh, "SourceIp": HOST_IP,
            "DestinationIp": DOC_IP, "DestinationPort": 443, "Protocol": "tcp", "Initiated": True}),
        _ev(base, 364.0, "firewall", None, "malicious_sim", {
            "action": "allow", "src": HOST_IP, "dst": DOC_IP, "dport": 443, "proto": "tcp"}),
        _ev(base, 563.0, "edr", None, "malicious_sim", {
            "alert": "Suspicious script activity", "process": "wscript.exe", "severity": "medium"}),
    ]


def decoy_events(base):
    """Benign admin inventory script: same script host, but different parent and an internal target."""
    g = _guid(900)
    wsh = "C:\\Windows\\System32\\wscript.exe"
    host, user = "ADMIN-PC-002", "COMPANY\\svc_inventory"
    return [
        _ev(base, 60, "sysmon", 1, "benign_decoy", {
            "ProcessGuid": g, "Image": wsh, "ParentImage": "C:\\Windows\\System32\\cmd.exe",
            "IntegrityLevel": "High", "Hashes": "SHA256=" + _hash("inventory-sim")}, host, user),
        _ev(base, 61, "sysmon", 11, "benign_decoy", {
            "ProcessGuid": g, "Image": wsh,
            "TargetFilename": "C:\\ProgramData\\inventory\\out.txt"}, host, user),
        _ev(base, 63, "sysmon", 3, "benign_decoy", {
            "ProcessGuid": g, "Image": wsh, "SourceIp": "10.0.0.22",
            "DestinationIp": "10.0.0.5", "DestinationPort": 445, "Protocol": "tcp", "Initiated": True}, host, user),
    ]


def noise_events(base, rng, count):
    out = []
    n = 100
    for _ in range(count):
        n += 1
        t = rng.uniform(-600, 900)
        kind = rng.choice(["chrome", "outlook", "svchost_net", "chrome_file"])
        g = _guid(n)
        if kind == "chrome":
            out.append(_ev(base, t, "sysmon", 1, "benign_noise", {
                "ProcessGuid": g, "Image": "C:\\Program Files\\Google\\Chrome\\chrome.exe",
                "ParentImage": "C:\\Windows\\explorer.exe", "IntegrityLevel": "Medium",
                "Hashes": "SHA256=" + _hash("chrome-sim")}))
        elif kind == "outlook":
            out.append(_ev(base, t, "sysmon", 1, "benign_noise", {
                "ProcessGuid": g, "Image": "C:\\Program Files\\Microsoft Office\\OUTLOOK.EXE",
                "ParentImage": "C:\\Windows\\explorer.exe", "IntegrityLevel": "Medium",
                "Hashes": "SHA256=" + _hash("outlook-sim")}))
        elif kind == "svchost_net":
            out.append(_ev(base, t, "sysmon", 3, "benign_noise", {
                "ProcessGuid": g, "Image": "C:\\Windows\\System32\\svchost.exe", "SourceIp": HOST_IP,
                "DestinationIp": rng.choice(NOISE_IPS), "DestinationPort": 443, "Protocol": "tcp", "Initiated": True}))
        else:
            out.append(_ev(base, t, "sysmon", 11, "benign_noise", {
                "ProcessGuid": g, "Image": "C:\\Program Files\\Google\\Chrome\\chrome.exe",
                "TargetFilename": "C:\\Users\\employee\\AppData\\Local\\Google\\Chrome\\Cache\\f_%06d" % rng.randint(1, 999999)}))
    return out


def generate(start=DEFAULT_START, seed=7, noise=40):
    base = parse_ts(start)
    rng = random.Random(seed)
    events = scenario_events(base) + decoy_events(base) + noise_events(base, rng, noise)
    events.sort(key=lambda e: e["ts"])
    return events


def write_jsonl(events, path):
    with open(path, "w", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e, sort_keys=True) + "\n")
