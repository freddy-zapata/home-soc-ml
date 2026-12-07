#!/usr/bin/env python3
r"""
reevaluate_b1.py - B1 offline concordance check (protocol v0.2 §2).

Re-derives, from wazuh-archives, the two custom detections of B1 and compares
them to the alerts Wazuh ACTUALLY emitted (wazuh-alerts) in the same range:

  * rule 100050 : re-applied as the SAME regex over 4104 scriptBlockText.
                  The regex is read from the committed rules file so it matches
                  the deployed lab exactly (no guessing).
  * sid 9000001 : Suricata custom scan signature (deterministic); we check the
                  archived alert events equal the emitted alerts.

Goal: ~100% concordance. If the offline reconstruction cannot reproduce B1,
it cannot be trusted to build B2 either -> fix before comparing B2.

Run where the indexer is reachable (Ubuntu localhost, or host via SSH tunnel).
Env: WAZUH_HOST, WAZUH_PASS. The victim does NOT need to be on.

Usage:
  python reevaluate_b1.py --start 2026-10-26T18:30:00Z --end 2026-11-12T00:00:00Z
  [--rules-xml ../../wazuh/manager/local_rules.xml]
"""
import argparse
import json
import os
import re
import sys
import warnings

import requests

warnings.filterwarnings("ignore")

HOST = os.environ.get("WAZUH_HOST", "https://WAZUH_MANAGER_IP:9200")
USER = os.environ.get("WAZUH_USER", "admin")
PASS = os.environ.get("WAZUH_PASS")


def g(d, *path, default=None):
    for k in path:
        if isinstance(d, dict) and k in d:
            d = d[k]
        else:
            return default
    return d


def read_pattern(xml_path):
    """Read the 100050 scriptBlockText alternation from the committed rules file."""
    if not os.path.exists(xml_path):
        sys.exit(f"ERROR: rules file not found: {xml_path} (pass --rules-xml)")
    t = open(xml_path, encoding="utf-8").read()
    m = re.search(r'name="win\.eventdata\.scriptBlockText"\s*>([^<]+)</field>', t)
    if not m:
        sys.exit(f"ERROR: could not find the 100050 scriptBlockText pattern in {xml_path}")
    return m.group(1).strip()


def scroll(index, body):
    if not PASS:
        sys.exit("ERROR: WAZUH_PASS not set")
    hdr = {"Content-Type": "application/json"}
    r = requests.get(f"{HOST}/{index}/_search?scroll=2m", auth=(USER, PASS), verify=False,
                     headers=hdr, data=json.dumps({**body, "size": 2000}))
    r.raise_for_status()
    j = r.json()
    sid = j.get("_scroll_id")
    try:
        while True:
            hits = j.get("hits", {}).get("hits", [])
            if not hits:
                break
            for h in hits:
                yield h.get("_source", {})
            r = requests.get(f"{HOST}/_search/scroll", auth=(USER, PASS), verify=False,
                             headers=hdr, data=json.dumps({"scroll": "2m", "scroll_id": sid}))
            r.raise_for_status()
            j = r.json()
            sid = j.get("_scroll_id")
    finally:
        if sid:
            try:
                requests.delete(f"{HOST}/_search/scroll", auth=(USER, PASS), verify=False,
                                headers=hdr, data=json.dumps({"scroll_id": [sid]}))
            except Exception:
                pass


def concordance(name, reproduced, actual, archived_keys, sample=5):
    """Classify every alert Wazuh actually emitted against what we reproduced
    from the archived events we scanned. Three outcomes per alert (Codex point 4):
    - matched       = Wazuh emitted it AND we reproduced it from archives (correct).
    - miss_present  = Wazuh emitted it, the event IS in the archived set we scanned,
                      but our re-derivation did NOT reproduce it -> reproduction BUG.
    - miss_absent   = Wazuh emitted it, the event is ABSENT from the archived set
                      -> archives/log-all completeness gap (best-effort), NOT a bug.
    And, independent of the above:
    - over_fire     = we reproduced an alert Wazuh did NOT emit -> reproduction BUG.

    Faithful requires BOTH over_fire == 0 AND miss_present == 0: reproducing nothing
    no longer passes, because the alerts' events sit in archived_keys as miss_present.
    'validated' means we positively reproduced at least one real alert (matched > 0):
    with 0 matches there is NO positive evidence of reproduction, whether because there
    were no alerts, or every alert was a bug (miss_present), or every alert's event was
    absent from archives (miss_absent, 0% completeness) -> never report that as a pass.
    completeness is |alerts whose event is in archives| / |alerts|, or None if no alerts.
    `archived_keys` must be the keys of ALL scanned archived events (matching or not),
    not only the reproduced subset."""
    reproduced, actual, archived_keys = set(reproduced), set(actual), set(archived_keys)
    matched = reproduced & actual
    over_fire = reproduced - actual
    miss = actual - reproduced
    miss_present = miss & archived_keys       # event was there, rule not reproduced = BUG
    miss_absent = miss - archived_keys         # event not in archives = completeness gap
    in_arch = actual & archived_keys
    completeness = (100.0 * len(in_arch) / len(actual)) if actual else None
    validated = len(matched) > 0   # positive evidence: at least one real alert reproduced
    faithful = (len(over_fire) == 0) and (len(miss_present) == 0)
    comp_s = f"{completeness:.2f}%" if completeness is not None else "n/a (no alerts in range)"
    print(f"\n[{name}] alerts(actual)={len(actual)}  reproduced={len(reproduced)}  "
          f"matched={len(matched)}  archived_events_scanned={len(archived_keys)}")
    print(f"       over-fire (reproduced but Wazuh didn't)          = {len(over_fire)}")
    print(f"       miss PRESENT in archives, not reproduced (BUG)   = {len(miss_present)}")
    print(f"       miss ABSENT from archives (completeness gap)     = {len(miss_absent)}")
    print(f"       reproduction faithful: {'YES' if faithful else 'NO'}   |   "
          f"archives completeness vs alerts: {comp_s}   |   "
          f"validated: {'YES' if validated else 'NO (0 alerts reproduced -> no positive evidence)'}")
    for lbl, st in (("over-fire", over_fire), ("miss-present-BUG", miss_present), ("miss-absent", miss_absent)):
        if st:
            print(f"       e.g. {lbl}: {list(sorted(map(str, st)))[:sample]}")
    return faithful, validated, completeness


def win_key(s):
    return (g(s, "data", "win", "system", "computer"),
            g(s, "data", "win", "system", "eventRecordID"))


def suri_key(s):
    return (g(s, "data", "flow_id"), s.get("timestamp"), g(s, "data", "alert", "signature_id"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", required=True)
    ap.add_argument("--end", required=True)
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--rules-xml",
                    default=os.path.join(here, "..", "..", "wazuh", "manager", "local_rules.xml"))
    a = ap.parse_args()

    pattern = read_pattern(a.rules_xml)
    rx = re.compile(pattern, re.IGNORECASE)  # Wazuh field match is case-insensitive (so -enc also hits -Encoding)
    rng = {"range": {"timestamp": {"gte": a.start, "lt": a.end}}}

    line = "=" * 60
    print(line)
    print("B1 OFFLINE CONCORDANCE")
    print(line)
    print(f"100050 pattern (from rules file): {pattern}")

    # ---- 100050: re-derive over archived 4104 events ----
    # all4104 = key of EVERY scanned 4104 event (matching or not). This is the archived
    # substrate: an alert whose event is here but was not reproduced is a BUG; an alert
    # whose event is NOT here is a completeness gap. (The old code kept only `repro`,
    # so it could never tell the two apart -> faithful=YES at 0% concordance.)
    repro, all4104 = set(), set()
    for s in scroll("wazuh-archives-*",
                    {"query": {"bool": {"filter": [rng, {"term": {"data.win.system.eventID": "4104"}}]}}}):
        all4104.add(win_key(s))
        if rx.search(g(s, "data", "win", "eventdata", "scriptBlockText") or ""):
            repro.add(win_key(s))
    actual = set()
    for s in scroll("wazuh-alerts-*",
                    {"query": {"bool": {"filter": [rng, {"term": {"rule.id": "100050"}}]}}}):
        actual.add(win_key(s))
    print(f"\n4104 events scanned in archives: {len(all4104)}")
    ok1, val1, comp1 = concordance("rule 100050", repro, actual, all4104)

    # ---- 9000001: Suricata scan signature ----
    # Every archived 9000001 event is both the reproduced set and the archived substrate
    # (there is no regex to re-derive), so miss_present is structurally 0 and any alert
    # not in archives is a completeness gap, never a bug.
    all9 = set()
    for s in scroll("wazuh-archives-*",
                    {"query": {"bool": {"filter": [rng, {"term": {"data.alert.signature_id": 9000001}}]}}}):
        all9.add(suri_key(s))
    actual9 = set()
    for s in scroll("wazuh-alerts-*",
                    {"query": {"bool": {"filter": [rng, {"term": {"data.alert.signature_id": 9000001}}]}}}):
        actual9.add(suri_key(s))
    ok2, val2, comp2 = concordance("sid 9000001", all9, actual9, all9)

    # ---- verdict ----
    # PASS requires: no reproduction bug on either rule (ok1 and ok2) AND something was
    # actually validated. 100050 is the rule under test; 9000001 with 0 alerts is "not
    # validated", reported but not a failure. Completeness is reported, never a hard fail.
    faithful = ok1 and ok2
    validated_any = val1 or val2
    print("\n" + line)
    if not faithful:
        print("RESULT: reproduction BUG -> fix before B2.")
        print("        Either we over-fired (flagged an alert Wazuh did not emit) or an alert's")
        print("        event WAS in the scanned archives but our re-derivation missed it")
        print("        (miss-present). See the per-rule samples above.")
    elif not validated_any:
        print("RESULT: NOT validated -> 0 alerts were reproduced (no positive evidence).")
        print("        No over-fire and no miss-present, so no bug was found, but either there")
        print("        were no 100050/9000001 alerts in range, or none of their events were in")
        print("        the scanned archives (completeness). Faithfulness here is vacuous: pick a")
        print("        range whose alerts' events are actually archived before trusting this.")
    else:
        print("RESULT: reproduction FAITHFUL on the scanned archives substrate.")
        print("        No over-fire and no present-but-not-reproduced alert.")
        c1 = f"{comp1:.2f}%" if comp1 is not None else "n/a"
        c2 = f"{comp2:.2f}%" if comp2 is not None else "n/a (no alerts)"
        print(f"        archives completeness vs alerts: 100050={c1}  9000001={c2}")
        print("        A gap below 100% = alerts whose event is absent from archives")
        print("        (log-all is best-effort). Document it as a completeness limitation;")
        print("        compute B1/B2/ML on the SAME archives substrate.")
        if not val1:
            print("        NOTE: rule 100050 had no alerts in range -> it was NOT validated here.")
    print(line)
    # exit 0 only when faithful AND something was validated; 2 otherwise.
    sys.exit(0 if (faithful and validated_any) else 2)


if __name__ == "__main__":
    main()
