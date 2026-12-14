"""Tiny detection engine: runs YAML-free Python rule definitions over JSON-lines auth/cloud logs.

Each rule is a small function plus metadata (MITRE ATT&CK technique, severity, Splunk SPL
equivalent). Rules are unit-tested against synthetic positive and negative log samples, the
same way detection content should be tested before it is promoted to a production SIEM.
"""
from __future__ import annotations

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from math import asin, cos, radians, sin, sqrt
from pathlib import Path
from typing import Callable, Iterable

log = logging.getLogger(__name__)


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    mitre: str
    entity: str
    evidence: dict = field(default_factory=dict)


@dataclass
class Rule:
    rule_id: str
    title: str
    severity: str
    mitre: str
    spl: str
    fn: Callable[[list[dict]], list[Alert]]


RULES: list[Rule] = []


def rule(rule_id, title, severity, mitre, spl):
    def wrap(fn):
        RULES.append(Rule(rule_id, title, severity, mitre, spl, fn))
        return fn
    return wrap


def _ts(e: dict) -> datetime:
    return datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))


def load_events(path: str | Path) -> list[dict]:
    events = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            log.warning("skipping malformed line %d in %s", n, path)
    return sorted(events, key=_ts)


@rule("DET-001", "Password spraying / brute force followed by success", "HIGH", "T1110",
      'index=auth action=failure | bin _time span=10m | stats count dc(user) by src_ip _time '
      '| where count>=10 | join src_ip [search index=auth action=success]')
def brute_force_then_success(events, threshold=10, window=timedelta(minutes=10)):
    alerts, fails = [], defaultdict(list)
    for e in events:
        if e.get("event") != "login":
            continue
        ip, t = e.get("src_ip"), _ts(e)
        fails[ip] = [x for x in fails[ip] if t - x <= window]
        if e.get("outcome") == "failure":
            fails[ip].append(t)
        elif e.get("outcome") == "success" and len(fails[ip]) >= threshold:
            alerts.append(Alert("DET-001", "Brute force followed by success", "HIGH", "T1110",
                                e["user"], {"src_ip": ip, "failures": len(fails[ip])}))
            fails[ip] = []
    return alerts


def _km(a, b):
    lat1, lon1, lat2, lon2 = map(radians, (*a, *b))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 6371 * 2 * asin(sqrt(h))


@rule("DET-002", "Impossible travel between successful logins", "MEDIUM", "T1078",
      'index=auth action=success | iplocation src_ip | streamstats last(lat) as plat '
      'last(lon) as plon last(_time) as pt by user | eval kmh=haversine/((_time-pt)/3600) | where kmh>900')
def impossible_travel(events, max_kmh=900):
    alerts, last = [], {}
    for e in events:
        if e.get("event") != "login" or e.get("outcome") != "success" or "geo" not in e:
            continue
        user, t, geo = e["user"], _ts(e), tuple(e["geo"])
        if user in last:
            pt, pgeo = last[user]
            hours = max((t - pt).total_seconds() / 3600, 1 / 60)
            speed = _km(pgeo, geo) / hours
            if speed > max_kmh:
                alerts.append(Alert("DET-002", "Impossible travel", "MEDIUM", "T1078", user,
                                    {"km_per_hour": round(speed), "from": pgeo, "to": geo}))
        last[user] = (t, geo)
    return alerts


@rule("DET-003", "Admin policy attached outside change window", "HIGH", "T1098.003",
      'index=cloudtrail eventName IN (AttachUserPolicy, AttachRolePolicy) '
      'requestParameters.policyArn="*AdministratorAccess" | where NOT change_ticket')
def admin_policy_attached(events):
    return [Alert("DET-003", "Administrator policy attached", "HIGH", "T1098.003",
                  e.get("actor", "unknown"), {"target": e.get("target"), "policy": e.get("policy_arn")})
            for e in events
            if e.get("event") in ("AttachUserPolicy", "AttachRolePolicy")
            and str(e.get("policy_arn", "")).endswith("/AdministratorAccess")
            and not e.get("change_ticket")]


@rule("DET-004", "Audit logging disabled", "CRITICAL", "T1562.008",
      'index=cloudtrail eventName IN (StopLogging, DeleteTrail, UpdateTrail)')
def logging_disabled(events):
    return [Alert("DET-004", "Audit logging disabled", "CRITICAL", "T1562.008",
                  e.get("actor", "unknown"), {"event": e["event"], "trail": e.get("target")})
            for e in events if e.get("event") in ("StopLogging", "DeleteTrail")]


@rule("DET-005", "MFA device removed then sign-in", "HIGH", "T1556.006",
      'index=auth (eventName=DeactivateMFADevice OR action=success) | transaction user maxspan=1h '
      'startswith=DeactivateMFADevice')
def mfa_removed_then_login(events, window=timedelta(hours=1)):
    alerts, removed = [], {}
    for e in events:
        if e.get("event") == "DeactivateMFADevice":
            removed[e.get("target")] = _ts(e)
        elif e.get("event") == "login" and e.get("outcome") == "success":
            t0 = removed.get(e["user"])
            if t0 and _ts(e) - t0 <= window:
                alerts.append(Alert("DET-005", "MFA removed then login", "HIGH", "T1556.006",
                                    e["user"], {"minutes_after": int((_ts(e) - t0).seconds / 60)}))
                removed.pop(e["user"], None)
    return alerts


def run_all(events: Iterable[dict]) -> list[Alert]:
    events = list(events)
    out: list[Alert] = []
    for r in RULES:
        try:
            out.extend(r.fn(events))
        except (KeyError, ValueError) as exc:  # one bad rule must not stop the others
            log.error("rule %s failed: %s", r.rule_id, exc)
    return out
