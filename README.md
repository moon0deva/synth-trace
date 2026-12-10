# synth-trace
Synthetic log generator and correlation demo for digital-forensics teaching. It is the companion code for the thesis *Artificial Intelligence-Assisted Cyberattacks: Threats, Case Studies, and Forensic Analysis* (Chapters 8, 10, 12 and Appendix B).

## Thesis

This project accompanies the independent research thesis
**Artificial Intelligence-Assisted Cyberattacks: Threats, Case Studies, and Forensic Analysis**
(December 2026).

- Thesis: Artificial Intelligence-Assisted Cyberattacks: Threats, Case Studies, and Forensic Analysis
- URL : https://www.academia.edu/183277253/Artificial_Intelligence_Assisted_Cyberattacks_Threats_Case_Studies_and_Forensic_Analysis
- Project description: Companion simulation project

## Purpose

The companion project, named synth-trace, is a small Python program that produces and analyzes the synthetic log records used in Thesis and applies the evidence-handling. It is a simulation of an email-borne script attack, modeled on techniques described in public reporting. It was not built from, and does not replay, any real incident, and it creates log lines only: no malware, exploit or payload is generated. Real logs will differ in field names, field order, formatting, timestamp precision and time zone.

## What it does

| Command | Purpose |  
|---|---|
| `generate` | Writes a labelled scenario (spoofed invoice email, script host, temp file, registry value, outbound connection, EDR alert) mixed with benign noise and one benign admin-script decoy, as JSON Lines. 
| `analyze` | Correlates events by process GUID, time, host, user and destination, applies one teaching rule, and writes a Markdown report and JSON findings. 
| `custody` / `verify` | SHA-256 hashing and a chain-of-custody CSV; re-hashing detects tampering. 
| `demo` | Runs all of the above. | |

The analyzer never claims that AI was used. Logs cannot show whether AI helped write a lure
or a script, and the report says so.

```bash
python -m ailogsim demo --outdir out
python -m ailogsim verify out/chain_of_custody.csv
python -m unittest discover -s tests -v
```
## Example output:

wrote 51 synthetic events to out/logs.jsonl
1 finding(s); report: out/report.md
evaluation vs ground truth: {'malicious_events': 8, 'caught': 8, 'benign_flagged': 0, 'recall': 1.0}

## Event schema (JSON Lines)

```json
{"ts": "2026-11-18T09:18:02.114Z", "source": "sysmon", "event_id": 1,
 "host": "OFFICE-PC-014", "user": "COMPANY\\employee", "synthetic": true,
 "label": "malicious_sim", "fields": {"ProcessGuid": "{SIM-GUID-0001}", "Image": "..."}}
```

`label` is ground truth for evaluating the demo rule only. The analyzer ignores it.

## Detection rule (teaching example)

A script host (`wscript.exe`, `cscript.exe`) started by a user application (`explorer.exe`,
Office, Outlook), followed within 5 minutes and under the same process GUID by a file write
in a user temp or AppData folder, a current-user registry change, or a connection to a
non-RFC1918 address. Confidence rises with the number of stages and with an SPF-failed email
shortly before, a matching firewall record and an EDR alert. The thresholds are for teaching
and would need tuning on real data.

## Limits

- Synthetic data cannot show real-world false-positive rates.
- One rule is not a detection strategy.
- Not a forensic tool: do not use it as evidence handling software on real cases.


