"""Generates synthetic logs. All users, IPs (RFC 5737 documentation ranges) and accounts are fake."""
import json, pathlib
from datetime import datetime, timedelta
base = datetime(2026, 1, 5, 9, 0)
ev = []
def add(m, **k): ev.append({"timestamp": (base + timedelta(minutes=m)).isoformat() + "Z", **k})
for i in range(12):
    add(i * 0.5, event="login", user=f"user{i%4}", src_ip="203.0.113.50", outcome="failure")
add(7, event="login", user="jdoe", src_ip="203.0.113.50", outcome="success", geo=[32.78, -96.80])
add(60, event="login", user="asmith", src_ip="198.51.100.7", outcome="success", geo=[32.78, -96.80])
add(90, event="login", user="asmith", src_ip="192.0.2.44", outcome="success", geo=[51.51, -0.13])
add(120, event="AttachRolePolicy", actor="svc-temp", target="role/app-runner",
    policy_arn="arn:aws:iam::aws:policy/AdministratorAccess")
add(121, event="AttachRolePolicy", actor="cloud-admin", target="role/break-glass",
    policy_arn="arn:aws:iam::aws:policy/AdministratorAccess", change_ticket="CHG-0001")
add(130, event="StopLogging", actor="svc-temp", target="org-trail")
add(140, event="DeactivateMFADevice", actor="bwong", target="bwong")
add(155, event="login", user="bwong", src_ip="198.51.100.9", outcome="success", geo=[32.9, -97.0])
out = pathlib.Path(__file__).with_name("sample_events.jsonl")
out.write_text("\n".join(json.dumps(e) for e in ev) + "\n")
print(f"wrote {len(ev)} events to {out}")
