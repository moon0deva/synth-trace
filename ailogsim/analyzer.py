"""Correlate synthetic events into a timeline and flag a suspicious script chain.

The rule is deliberately simple and for teaching. It does not try to detect AI,
because log data cannot show whether AI helped write a lure or a script.
"""
import ipaddress
import json
from datetime import timedelta

from .generator import parse_ts

SCRIPT_HOSTS = {"wscript.exe", "cscript.exe"}
USER_LAUNCHERS = {"explorer.exe", "winword.exe", "excel.exe", "outlook.exe"}
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def base(path):
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def is_internal(ip):
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in INTERNAL)


def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _t(e):
    return parse_ts(e["ts"])


def detect(events, window=300, mail_lookback=1800):
    events = sorted(events, key=lambda e: e["ts"])
    findings = []
    for e in events:
        if e["source"] != "sysmon" or e["event_id"] != 1:
            continue
        f = e["fields"]
        if base(f["Image"]) not in SCRIPT_HOSTS or base(f["ParentImage"]) not in USER_LAUNCHERS:
            continue
        guid, start = f["ProcessGuid"], _t(e)
        end = start + timedelta(seconds=window)
        related = [x for x in events if x["source"] == "sysmon"
                   and x["fields"].get("ProcessGuid") == guid and start <= _t(x) <= end]
        file_ev = [x for x in related if x["event_id"] == 11 and
                   any(p in x["fields"]["TargetFilename"].lower() for p in ("\\temp\\", "\\appdata\\"))]
        reg_ev = [x for x in related if x["event_id"] == 13 and x["fields"]["TargetObject"].upper().startswith(("HKU", "HKCU"))]
        net_ev = [x for x in related if x["event_id"] == 3 and not is_internal(x["fields"]["DestinationIp"])]
        stages = {"file_write_user_dir": bool(file_ev), "registry_set": bool(reg_ev), "external_connection": bool(net_ev)}
        n = sum(stages.values())
        if n == 0:
            continue
        local = e["user"].split("\\")[-1].lower()
        mail = [x for x in events if x["source"] == "email" and x["fields"].get("spf") == "fail"
                and x["fields"]["to"].lower().startswith(local) and start - timedelta(seconds=mail_lookback) <= _t(x) <= start]
        fw, edr = [], []
        for nx in net_ev:
            fw += [x for x in events if x["source"] == "firewall" and x["fields"]["dst"] == nx["fields"]["DestinationIp"]
                   and abs((_t(x) - _t(nx)).total_seconds()) <= 5]
        edr = [x for x in events if x["source"] == "edr" and x["host"] == e["host"] and start <= _t(x) <= start + timedelta(seconds=600)]
        sec = [x for x in events if x["source"] == "security" and x["event_id"] == 4688 and x["host"] == e["host"]
               and base(x["fields"]["NewProcessName"]) == base(f["Image"]) and abs((_t(x) - start).total_seconds()) <= 2]
        conf = "high" if n == 3 and mail else "medium" if n >= 2 else "low"
        chain = sorted([e] + file_ev + reg_ev + net_ev + mail + fw + edr + sec, key=lambda x: x["ts"])
        findings.append({
            "rule": "script-host-from-user-app-with-follow-on-activity",
            "host": e["host"], "user": e["user"], "process_guid": guid,
            "stages": stages, "email_spf_fail_before": bool(mail),
            "firewall_corroborated": bool(fw), "edr_alert_seen": bool(edr),
            "confidence": conf,
            "ai_involvement": "indeterminate: logs do not show whether AI was used",
            "timeline": chain,
        })
    return findings


def report_markdown(findings):
    lines = ["# Simulated incident report", "",
             "> All events are SIMULATED. Real logs will differ in fields, format and precision.", ""]
    if not findings:
        lines.append("No findings.")
    for i, f in enumerate(findings, 1):
        lines += [f"## Finding {i}: {f['host']} ({f['confidence']} confidence)", "",
                  f"- Rule: `{f['rule']}`", f"- User: `{f['user']}`", f"- Process GUID: `{f['process_guid']}`",
                  "- Stages seen: " + ", ".join(k for k, v in f["stages"].items() if v),
                  f"- Email SPF failure shortly before: {f['email_spf_fail_before']}",
                  f"- Firewall corroboration: {f['firewall_corroborated']}",
                  f"- EDR alert: {f['edr_alert_seen']}",
                  f"- AI involvement: {f['ai_involvement']}", "", "| Time (UTC) | Source | Event |", "|---|---|---|"]
        for x in f["timeline"]:
            fl = x["fields"]
            desc = fl.get("TargetFilename") or fl.get("TargetObject") or fl.get("DestinationIp") or fl.get("Image") \
                or fl.get("NewProcessName") or fl.get("alert") or fl.get("subject") or fl.get("dst")
            lines.append(f"| {x['ts']} | {x['source']}{'/' + str(x['event_id']) if x['event_id'] else ''} | {desc} |")
        lines.append("")
    lines += ["## Limits", "",
              "- A correlated sequence supports a likely compromise; it does not prove intent or impact.",
              "- Nothing here shows whether AI wrote the lure or the script.",
              "- Rule thresholds are teaching values and need tuning on real data."]
    return "\n".join(lines) + "\n"


def evaluate(events, findings):
    """Compare findings with ground-truth labels (for the simulator only)."""
    flagged = {id(x) for f in findings for x in f["timeline"]}
    flagged_keys = {(x["ts"], x["source"], x["event_id"]) for f in findings for x in f["timeline"]}
    mal = [e for e in events if e["label"] == "malicious_sim"]
    ben = [e for e in events if e["label"] != "malicious_sim"]
    tp = sum((e["ts"], e["source"], e["event_id"]) in flagged_keys for e in mal)
    fp = sum((e["ts"], e["source"], e["event_id"]) in flagged_keys for e in ben)
    return {"malicious_events": len(mal), "caught": tp, "benign_flagged": fp,
            "recall": round(tp / len(mal), 3) if mal else None}
