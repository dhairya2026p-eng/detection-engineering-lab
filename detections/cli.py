"""python -m detections.cli data/sample_events.jsonl"""
import argparse, json, logging, sys
from .engine import RULES, load_events, run_all

def main(argv=None):
    p = argparse.ArgumentParser(description="Run detection rules over JSON-lines logs.")
    p.add_argument("logfile"); p.add_argument("--list", action="store_true", help="list rules and SPL")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    if a.list:
        for r in RULES:
            print(f"{r.rule_id} [{r.severity}] {r.mitre} {r.title}\n    SPL: {r.spl}")
        return 0
    alerts = run_all(load_events(a.logfile))
    if a.json:
        print(json.dumps([x.__dict__ for x in alerts], indent=2, default=str))
    else:
        for x in alerts:
            print(f"[{x.severity}] {x.rule_id} {x.mitre} {x.title} -> {x.entity} {x.evidence}")
    return 1 if alerts else 0

if __name__ == "__main__":
    sys.exit(main())
