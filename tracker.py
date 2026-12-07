#!/usr/bin/env python3
"""
tracker.py - Explore threat actor profiles mapped to MITRE ATT&CK.

Commands:
  list                      All tracked groups
  show GROUP                Full profile (name, alias or MITRE ID)
  technique TID             Which groups use a technique (e.g. T1110.003)
  common GROUP GROUP...     Techniques the groups share
  search WORD               Search names, aliases, targets and operations
  tactics GROUP             A group's techniques grouped by tactic
  gaps GROUP                Which of a group's techniques you can/can't detect
  navigator GROUP... -o F   Export an ATT&CK Navigator layer (JSON)

Examples:
  python3 tracker.py show "cozy bear"
  python3 tracker.py technique T1110.003
  python3 tracker.py common APT29 APT28
  python3 tracker.py gaps "Salt Typhoon"
  python3 tracker.py navigator "Scattered Spider" "Volt Typhoon" -o layer.json

Standard library only.
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

DATA = Path(__file__).parent / "data"
TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access",
                "Execution", "Persistence", "Privilege Escalation",
                "Defense Evasion", "Credential Access", "Discovery",
                "Lateral Movement", "Collection", "Command and Control",
                "Exfiltration", "Impact"]


def load():
    groups = json.loads((DATA / "groups.json").read_text())["groups"]
    techniques = json.loads((DATA / "techniques.json").read_text())
    det_path = DATA / "my_detections.json"
    detections = json.loads(det_path.read_text()) if det_path.exists() else {}
    detections.pop("_about", None)
    return groups, techniques, detections


def find_group(groups, query):
    q = query.lower().strip()
    for g in groups:
        names = [g["id"], g["name"]] + g["aliases"]
        if q in (n.lower() for n in names):
            return g
    matches = [g for g in groups
               if any(q in n.lower() for n in [g["name"]] + g["aliases"])]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        sys.exit(f"No group matches '{query}'. Try: python3 tracker.py list")
    sys.exit(f"'{query}' matches several groups: {', '.join(g['name'] for g in matches)}")


def tname(techniques, tid):
    return techniques.get(tid, {}).get("name", "(unknown technique)")


def url(tid):
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def cmd_list(groups, techniques, detections, args):
    print(f"{'ID':<7} {'Name':<18} {'Type':<14} Attribution")
    print("-" * 78)
    for g in sorted(groups, key=lambda g: g["name"]):
        print(f"{g['id']:<7} {g['name']:<18} {g['type']:<14} {g['attribution'][:40]}")


def cmd_show(groups, techniques, detections, args):
    g = find_group(groups, args.group)
    print(f"\n{g['name']}  ({g['id']})")
    print("=" * (len(g["name"]) + len(g["id"]) + 4))
    print(f"Also known as: {', '.join(g['aliases'])}")
    print(f"Type:          {g['type']}")
    print(f"Attribution:   {g['attribution']}")
    print(f"Motivation:    {g['motivation']}")
    print(f"Targets:       {'; '.join(g['targets'])}")
    print("\nNotable operations:")
    for op in g["notable_operations"]:
        print(f"  {op['year']:<10} {op['name']}")
    print(f"\nTechniques ({len(g['techniques'])}, representative subset):")
    for tid in sorted(g["techniques"]):
        mark = "*" if tid in detections else " "
        print(f" {mark} {tid:<10} {tname(techniques, tid)}")
    if any(t in detections for t in g["techniques"]):
        print("   (* = you have a detection for this; see `gaps`)")
    print("\nSources:")
    for s in g["sources"]:
        print(f"  {s}")


def cmd_technique(groups, techniques, detections, args):
    tid = args.tid.upper()
    users = [g for g in groups if tid in g["techniques"]]
    print(f"\n{tid}  {tname(techniques, tid)}")
    print(url(tid))
    if tid in detections:
        print(f"Your detections: {', '.join(detections[tid])}")
    print(f"\nUsed by {len(users)} of {len(groups)} tracked groups:")
    for g in users:
        print(f"  {g['name']:<18} ({g['id']})  {g['type']}")


def cmd_common(groups, techniques, detections, args):
    selected = [find_group(groups, q) for q in args.groups]
    shared = set(selected[0]["techniques"])
    for g in selected[1:]:
        shared &= set(g["techniques"])
    names = " & ".join(g["name"] for g in selected)
    print(f"\nTechniques shared by {names}: {len(shared)}")
    for tid in sorted(shared):
        print(f"  {tid:<10} {tname(techniques, tid)}")
    if shared:
        print("\nDetecting these gives you coverage against all of them at once.")


def cmd_search(groups, techniques, detections, args):
    q = args.word.lower()
    found = False
    for g in groups:
        hay = {"name/alias": [g["name"]] + g["aliases"], "target": g["targets"],
               "operation": [o["name"] for o in g["notable_operations"]],
               "attribution": [g["attribution"]], "motivation": [g["motivation"]]}
        for field, values in hay.items():
            for v in values:
                if q in v.lower():
                    print(f"  {g['name']:<18} [{field}] {v}")
                    found = True
    if not found:
        print("No matches.")


def by_tactic(g, techniques):
    out = defaultdict(list)
    for tid in g["techniques"]:
        out[techniques.get(tid, {}).get("tactic", "Unknown")].append(tid)
    return out


def cmd_tactics(groups, techniques, detections, args):
    g = find_group(groups, args.group)
    grouped = by_tactic(g, techniques)
    print(f"\n{g['name']} - kill chain view")
    for tactic in TACTIC_ORDER + ["Unknown"]:
        if tactic in grouped:
            print(f"\n{tactic}")
            for tid in sorted(grouped[tactic]):
                print(f"  {tid:<10} {tname(techniques, tid)}")


def cmd_gaps(groups, techniques, detections, args):
    g = find_group(groups, args.group)
    covered = [t for t in g["techniques"] if t in detections]
    missing = [t for t in g["techniques"] if t not in detections]
    pct = 100 * len(covered) // max(len(g["techniques"]), 1)
    print(f"\nDetection coverage vs {g['name']}: {len(covered)}/{len(g['techniques'])} ({pct}%)")
    bar = "#" * (pct // 5) + "." * (20 - pct // 5)
    print(f"[{bar}]")
    print("\nCOVERED:")
    for tid in covered or []:
        print(f"  + {tid:<10} {tname(techniques, tid):<55} {', '.join(detections[tid])}")
    if not covered:
        print("  none yet")
    print("\nGAPS (ideas for your next detection):")
    for tid in missing:
        print(f"  - {tid:<10} {tname(techniques, tid)}")


def cmd_navigator(groups, techniques, detections, args):
    """Build a layer for https://mitre-attack.github.io/attack-navigator/
    Score = how many of the selected groups use the technique.
    Techniques you can detect get a comment saying so."""
    selected = [find_group(groups, q) for q in args.groups]
    counts = defaultdict(list)
    for g in selected:
        for tid in g["techniques"]:
            counts[tid].append(g["name"])
    layer = {
        "name": " + ".join(g["name"] for g in selected),
        "versions": {"attack": "20", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Generated by threat-actor-tracker. Score = number of selected groups using the technique.",
        "techniques": [
            {"techniqueID": tid, "score": len(names),
             "comment": "Used by: " + ", ".join(names) +
                        (f" | Detected by: {', '.join(detections[tid])}" if tid in detections else ""),
             "enabled": True}
            for tid, names in sorted(counts.items())
        ],
        "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 1,
                     "maxValue": max(len(selected), 2)},
        "legendItems": [],
    }
    with open(args.output, "w") as f:
        json.dump(layer, f, indent=2)
    print(f"Layer with {len(counts)} techniques saved to {args.output}")
    print("Open https://mitre-attack.github.io/attack-navigator/ -> Open Existing Layer -> Upload from local")


def main():
    ap = argparse.ArgumentParser(description="Threat actor profiles mapped to MITRE ATT&CK.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    p = sub.add_parser("show"); p.add_argument("group")
    p = sub.add_parser("technique"); p.add_argument("tid")
    p = sub.add_parser("common"); p.add_argument("groups", nargs="+")
    p = sub.add_parser("search"); p.add_argument("word")
    p = sub.add_parser("tactics"); p.add_argument("group")
    p = sub.add_parser("gaps"); p.add_argument("group")
    p = sub.add_parser("navigator"); p.add_argument("groups", nargs="+")
    p.add_argument("-o", "--output", default="layer.json")
    args = ap.parse_args()

    groups, techniques, detections = load()
    globals()[f"cmd_{args.cmd}"](groups, techniques, detections, args)


if __name__ == "__main__":
    main()
