#!/usr/bin/env python3
r"""
reevaluate_b2.py - Offline check of a B2 candidate for rule 100050 (protocol v0.2 §2).

B2 = the SAME B1 rule set, only tuned (no rule is added per attack). This tool
re-applies two patterns side by side on the SAME archived substrate
(wazuh-archives, PowerShell Operational EventID 4104, scriptBlockText):

  * B1: the 100050 alternation read from the committed rules file (frozen lab),
        compiled exactly as reevaluate_b1.py does (case-insensitive).
  * B2: a CANDIDATE given as data (JSON list of token regexes). Nothing about the
        candidate is hard-coded here, so candidates can be compared without
        touching code.

It reports, per 4104 event and per (entity, window):
  - removed : B1 fires, B2 does not (expected: benign admin / generator scripts)
  - added   : B2 fires, B1 does not (new tokens can ADD alerts; always reported)
  - attack windows (label=1 from the attack registry) flagged by B1 and LOST by B2;
    for each, how many of its B1 hits have a script text that ALSO occurs in a
    background window (recurring benign activity such as a traffic generator).
    Only the remaining hits ("unexplained") need adjudication by a person
    (emulation vs instrumentation/operator scripts); the verdict stays strict.
  - per-token hit counts split by window class (attack / excluded / background)

Window classes reuse build_features.load_attacks + label_and_exclude, so they
mean exactly what they mean in the feature table. "background" = no attack
label in the registries given; it is NOT verified benign unless the range is a
curated benign session. A window flag is not attribution: a window can be
flagged by concurrent benign activity or by attack instrumentation (e.g. the N2
parent block), so lost/gained windows must be reviewed event by event.

It does NOT freeze B2 and does NOT decide that B2 is better. The candidate is
"acceptable on this range" only if ALL hold:
  1. B1 flagged at least one attack window (otherwise loss is NOT assessable),
  2. B2 loses none of those attack windows,
  3. B2 removes at least one background alert.
Results are comparable only if reevaluate_b1.py was faithful on the same range.
Never run it on the reserved test sessions (09-10 Nov) to tune anything.

Input (one of):
  --start/--end         scan wazuh-archives through the indexer (SSH tunnel);
                        env WAZUH_HOST, WAZUH_USER, WAZUH_PASS (same as reevaluate_b1.py)
  --events-jsonl FILE   re-run on a scan saved earlier with --save-events (no indexer)

PRIVACY: --save-events and --out-json contain lab telemetry (script block text
when --excerpt > 0). Write them under notas/, never inside this repository.

Usage (Windows host, from the repo root, tunnel open):
  python ml/eval/reevaluate_b2.py --start 2026-10-26T18:30:00Z --end 2026-11-12T00:00:00Z ^
      --candidate experimental/wazuh_rules_b2/candidate_100050.json ^
      --labels "data/attacks_PILOTO-*.csv" ^
      --save-events ../notas/b2/events_4104.jsonl --out-json ../notas/b2/B2-report.json
  python ml/eval/reevaluate_b2.py --events-jsonl ../notas/b2/events_4104.jsonl ^
      --candidate experimental/wazuh_rules_b2/candidate_100050.json --labels "data/attacks_PILOTO-*.csv"

Exit code: 0 = acceptable on this range, 2 = not acceptable / not assessable, 1 = error.
"""
import argparse
import datetime as dt
import glob
import hashlib
import importlib.util
import json
import os
import re
import sys
from collections import Counter

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
CLASSES = ("attack", "excluded", "background")


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B1 = _load("reevaluate_b1", "ml/eval/reevaluate_b1.py")      # read_pattern, scroll, g, win_key
BF = _load("build_features", "ml/features/build_features.py")  # to_utc, load_attacks, label_and_exclude


# ----------------------------------------------------------------- inputs
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def b1_alternatives(pattern):
    """Per-alternative regexes of the B1 pattern (for per-token counts only).
    The combined B1 decision always uses the whole pattern, as reevaluate_b1.py."""
    if "(" in pattern or ")" in pattern:
        return [("B1(all)", re.compile(pattern, re.IGNORECASE))]
    return [(alt, re.compile(alt, re.IGNORECASE)) for alt in pattern.split("|") if alt]


def load_candidate(path):
    """Load the B2 candidate JSON: {"name", "version", "tokens": [{"id", "regex"}, ...]}."""
    if not os.path.exists(path):
        sys.exit(f"ERROR: candidate file not found: {path}")
    with open(path, encoding="utf-8") as f:
        cand = json.load(f)
    toks = cand.get("tokens") or []
    if not toks:
        sys.exit(f"ERROR: candidate has no tokens: {path}")
    out, ids = [], set()
    for t in toks:
        tid, rx = t.get("id"), t.get("regex")
        if not tid or not rx:
            sys.exit(f"ERROR: every token needs 'id' and 'regex': {t}")
        if tid in ids:
            sys.exit(f"ERROR: duplicate token id in candidate: {tid}")
        ids.add(tid)
        try:
            out.append((tid, re.compile(rx, re.IGNORECASE)))
        except re.error as e:
            sys.exit(f"ERROR: token {tid!r} has an invalid regex: {e}")
    return cand, out


def load_labels(patterns):
    """Expand globs (PowerShell does not) and load each registry with build_features rules."""
    paths = []
    for p in patterns or []:
        m = sorted(glob.glob(p))
        if not m:
            sys.exit(f"ERROR: --labels matched no file: {p}")
        paths += m
    if not paths:
        return None, []
    frames = [BF.load_attacks(p) for p in paths]
    return pd.concat(frames, ignore_index=True), paths


def to_utc_iso(s):
    """Parse ISO-8601 timestamps of MIXED shapes ('...Z', '...2850892Z', '...+0000').
    pandas >= 2 infers one format from the first value and, with errors='coerce',
    silently turns the other shapes into NaT; format='ISO8601' parses each value.
    pandas 1.x has no 'ISO8601' format but already parses element by element."""
    try:
        return pd.to_datetime(s, utc=True, errors="coerce", format="ISO8601")
    except (TypeError, ValueError):
        return pd.to_datetime(s, utc=True, errors="coerce")


def _key(k):
    return tuple(None if x is None else str(x) for x in k)


def normalize(src):
    """Archived _source -> 4104 record, or None. Already-normalized records pass through."""
    if "key" in src and "text" in src:
        rec = dict(src)
        rec["key"] = _key(rec["key"])
        return rec
    sysd = B1.g(src, "data", "win", "system", default={}) or {}
    if str(sysd.get("eventID", "")).strip() != "4104":
        return None
    return {
        "key": _key(B1.win_key(src)),
        "agent_id": B1.g(src, "agent", "id"),
        "agent_name": B1.g(src, "agent", "name"),
        "event_time": sysd.get("systemTime") or src.get("timestamp"),
        "received": src.get("timestamp"),
        "text": B1.g(src, "data", "win", "eventdata", "scriptBlockText") or "",
    }


def fetch(start, end):
    rng = {"range": {"timestamp": {"gte": start, "lt": end}}}
    q = {"query": {"bool": {"filter": [rng, {"term": {"data.win.system.eventID": "4104"}}]}}}
    recs = []
    for s in B1.scroll("wazuh-archives-*", q):
        r = normalize(s)
        if r is not None:
            recs.append(r)
    return recs


def save_jsonl(records, path):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            r = dict(r)
            r["key"] = list(r["key"])
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def read_jsonl(path):
    if not os.path.exists(path):
        sys.exit(f"ERROR: events file not found: {path}")
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                r = normalize(json.loads(line))
                if r is not None:
                    out.append(r)
    return out


# ----------------------------------------------------------------- core
def _iso(t):
    return None if pd.isna(t) else pd.Timestamp(t).isoformat().replace("+00:00", "Z")


def _empty_report(skipped):
    zero_ev = {"events": 0, "b1": 0, "b2": 0, "both": 0, "removed": 0, "added": 0}
    zero_w = {"windows": 0, "b1_flagged": 0, "b2_flagged": 0, "lost": 0, "gained": 0}
    return {
        "skipped": dict(skipped), "events_scanned": 0,
        "events_by_class": {c: dict(zero_ev) for c in CLASSES + ("total",)},
        "windows_by_class": {c: dict(zero_w) for c in CLASSES},
        "tokens_b1": {}, "tokens_b2": {}, "lost_attack_windows": [], "gained_attack_windows": [],
        "samples": {"removed_background": [], "added": [], "lost_attack_events": [],
                    "lost_unexplained_b1_events": []},
        "verdict": {"assessable": False, "no_attack_window_lost": True,
                    "reduces_background": False, "lost_windows_needing_adjudication": 0,
                    "acceptable_on_range": False},
    }


def compare(records, b1_rx, b1_alts, b2_tokens, attacks=None, window="5min", excerpt=0, sample=10):
    """Pure comparison B1 vs B2 on normalized 4104 records. Returns a report dict."""
    skipped = Counter()
    rows, seen = [], set()
    for r in records:
        if r is None:
            continue
        ent = r.get("agent_id") or r.get("agent_name") or "unknown"
        ent = str(ent).strip()
        if ent == "000":                       # Wazuh manager, not an endpoint (as build_features)
            skipped["manager_agent_000"] += 1
            continue
        k = _key(r["key"])
        if None not in k:
            if k in seen:                      # same event archived twice -> count once (as B1 sets)
                skipped["duplicate_key"] += 1
                continue
            seen.add(k)
        else:
            skipped["incomplete_key_kept"] += 1
        rows.append({"key": k, "entity": ent, "agent_name": r.get("agent_name"),
                     "event_time": r.get("event_time"), "text": r.get("text") or ""})

    df = pd.DataFrame(rows, columns=["key", "entity", "agent_name", "event_time", "text"])
    df["event_time"] = to_utc_iso(df["event_time"])
    bad = df["event_time"].isna()
    if bad.any():
        skipped["invalid_event_time"] += int(bad.sum())
    df = df[~bad].reset_index(drop=True)
    if df.empty:
        return _empty_report(skipped)

    wlen = pd.Timedelta(window)
    df["win"] = df["event_time"].dt.floor(window)
    text = df["text"].astype(str)
    df["b1"] = text.map(lambda t: bool(b1_rx.search(t)))
    df["b1_alts"] = text.map(lambda t: [n for n, rx in b1_alts if rx.search(t)])
    df["b2_toks"] = text.map(lambda t: [n for n, rx in b2_tokens if rx.search(t)])
    df["b2"] = df["b2_toks"].map(bool)

    feats = df[["entity", "win"]].drop_duplicates().reset_index(drop=True)
    if attacks is not None and len(attacks):
        entmap = df.groupby("entity")["agent_name"].agg(lambda s: set(x for x in s.dropna())).to_dict()
        feats = BF.label_and_exclude(feats, entmap, attacks, wlen)
    else:
        feats["label"], feats["excluded"], feats["mixed"] = 0, False, False
    feats["cls"] = "background"
    feats.loc[feats["excluded"].astype(bool), "cls"] = "excluded"
    feats.loc[feats["label"] == 1, "cls"] = "attack"
    df = df.merge(feats[["entity", "win", "cls", "mixed"]], on=["entity", "win"], how="left")

    # A B1 hit inside an attack window whose exact (whitespace-normalized) script text also
    # occurs in a background window is recurring benign activity (e.g. a traffic generator),
    # not the emulation. Only the remaining "unexplained" hits need adjudication.
    df["norm"] = df["text"].astype(str).str.replace(r"\s+", " ", regex=True).str.strip()
    bg_texts = set(df.loc[df.cls == "background", "norm"])
    df["b1_bg"] = df["b1"] & df["norm"].isin(bg_texts)

    def ev_counts(s):
        return {"events": int(len(s)), "b1": int(s.b1.sum()), "b2": int(s.b2.sum()),
                "both": int((s.b1 & s.b2).sum()), "removed": int((s.b1 & ~s.b2).sum()),
                "added": int((~s.b1 & s.b2).sum())}

    events_by_class = {c: ev_counts(df[df.cls == c]) for c in CLASSES}
    events_by_class["total"] = ev_counts(df)

    sep = "\x1f"   # list-valued aggregations are joined (pandas agg needs scalars)
    w = df.groupby(["entity", "win", "cls"], as_index=False).agg(
        n4104=("b1", "size"), b1=("b1", "any"), b2=("b2", "any"), mixed=("mixed", "any"),
        b1_events=("b1", "sum"), b1_bg_events=("b1_bg", "sum"),
        b1_alts=("b1_alts", lambda s: sep.join(sorted({x for l in s for x in l}))),
        b2_toks=("b2_toks", lambda s: sep.join(sorted({x for l in s for x in l}))))
    windows_by_class = {}
    for c in CLASSES:
        s = w[w.cls == c]
        windows_by_class[c] = {"windows": int(len(s)), "b1_flagged": int(s.b1.sum()),
                               "b2_flagged": int(s.b2.sum()), "lost": int((s.b1 & ~s.b2).sum()),
                               "gained": int((~s.b1 & s.b2).sum())}

    def wrow(r):
        return {"entity": r.entity, "window": _iso(r.win), "n4104": int(r.n4104),
                "mixed": bool(r.mixed), "b1_events": int(r.b1_events),
                "b1_events_seen_in_background": int(r.b1_bg_events),
                "b1_tokens": r.b1_alts.split(sep) if r.b1_alts else [],
                "b2_tokens": r.b2_toks.split(sep) if r.b2_toks else []}

    att = w[w.cls == "attack"]
    lost_w = [wrow(r) for r in att[att.b1 & ~att.b2].sort_values("win").itertuples()]
    gained_w = [wrow(r) for r in att[~att.b1 & att.b2].sort_values("win").itertuples()]

    def tok_table(col, names):
        return {n: {c: int(df[df.cls == c][col].map(lambda l, n=n: n in l).sum()) for c in CLASSES}
                for n in names}

    def erow(r):
        d = {"key": list(r.key), "entity": r.entity, "event_time": _iso(r.event_time),
             "window": _iso(r.win), "class": r.cls, "b1_tokens": r.b1_alts, "b2_tokens": r.b2_toks}
        if excerpt > 0:
            d["excerpt"] = re.sub(r"\s+", " ", r.text)[:excerpt]
        return d

    df = df.sort_values(["event_time", "entity"])
    rem_bg = df[(df.cls == "background") & df.b1 & ~df.b2]
    added = df[~df.b1 & df.b2]
    lost_keys = {(x["entity"], x["window"]) for x in lost_w}
    lost_ev = df[df.apply(lambda r: (r.entity, _iso(r.win)) in lost_keys, axis=1)] if lost_keys else df.iloc[0:0]
    lost_unexpl = lost_ev[lost_ev.b1 & ~lost_ev.b1_bg]
    n_lost_unexpl_w = sum(1 for x in lost_w if x["b1_events"] > x["b1_events_seen_in_background"])

    assessable = windows_by_class["attack"]["b1_flagged"] > 0
    no_loss = windows_by_class["attack"]["lost"] == 0
    reduces = events_by_class["background"]["removed"] > 0
    return {
        "skipped": dict(skipped), "events_scanned": int(len(df)),
        "events_by_class": events_by_class, "windows_by_class": windows_by_class,
        "tokens_b1": tok_table("b1_alts", [n for n, _ in b1_alts]),
        "tokens_b2": tok_table("b2_toks", [n for n, _ in b2_tokens]),
        "lost_attack_windows": lost_w, "gained_attack_windows": gained_w,
        "samples": {"removed_background": [erow(r) for r in rem_bg.head(sample).itertuples()],
                    "added": [erow(r) for r in added.head(sample).itertuples()],
                    "lost_attack_events": [erow(r) for r in lost_ev.itertuples()],
                    "lost_unexplained_b1_events": [erow(r) for r in lost_unexpl.itertuples()]},
        "verdict": {"assessable": bool(assessable), "no_attack_window_lost": bool(no_loss),
                    "reduces_background": bool(reduces),
                    "lost_windows_needing_adjudication": int(n_lost_unexpl_w),
                    "acceptable_on_range": bool(assessable and no_loss and reduces)},
    }


# ----------------------------------------------------------------- output
def print_report(rep, meta):
    line = "=" * 64
    print(line)
    print("B2 CANDIDATE OFFLINE CHECK (rule 100050, 4104 scriptBlockText)")
    print(line)
    print(f"candidate : {meta['candidate']['name']} v{meta['candidate']['version']}")
    print(f"source    : {meta['source']}")
    print(f"labels    : {len(meta['labels'])} registry file(s)")
    print(f"4104 events scanned (unique): {rep['events_scanned']}   skipped: {rep['skipped'] or '{}'}")
    print("\nEVENTS        events    B1    B2  removed  added")
    for c in CLASSES + ("total",):
        e = rep["events_by_class"][c]
        print(f"  {c:<10} {e['events']:>7} {e['b1']:>5} {e['b2']:>5} {e['removed']:>8} {e['added']:>6}")
    print("\nWINDOWS       windows  B1-flag  B2-flag  lost  gained")
    for c in CLASSES:
        x = rep["windows_by_class"][c]
        print(f"  {c:<10} {x['windows']:>8} {x['b1_flagged']:>8} {x['b2_flagged']:>8} "
              f"{x['lost']:>5} {x['gained']:>7}")
    for title, key in (("B1 alternatives", "tokens_b1"), ("B2 tokens", "tokens_b2")):
        print(f"\n{title} (events matched: attack / excluded / background)")
        for n, d in rep[key].items():
            print(f"  {n:<22} {d['attack']:>5} / {d['excluded']:>5} / {d['background']:>6}")
    if rep["lost_attack_windows"]:
        print("\nLOST attack windows (B1 flagged, B2 not) - review event by event:")
        print("  (B1 hits = events firing B1; seen-in-bg = same script text also in a background window)")
        for x in rep["lost_attack_windows"]:
            print(f"  {x['entity']} {x['window']} n4104={x['n4104']} mixed={x['mixed']} "
                  f"B1 hits={x['b1_events']} seen-in-bg={x['b1_events_seen_in_background']} B1={x['b1_tokens']}")
        un = rep["samples"]["lost_unexplained_b1_events"]
        print(f"  -> {rep['verdict']['lost_windows_needing_adjudication']} lost window(s) with B1 hits NOT seen "
              f"in background ({len(un)} event(s)); adjudicate them (emulation vs instrumentation/operator):")
        for e in un:
            print(f"     {e['event_time']} B1={e['b1_tokens']} {e.get('excerpt', '')[:90]}")
    if rep["gained_attack_windows"]:
        print("\nGAINED attack windows (B2 flagged, B1 not) - not attribution by itself:")
        for x in rep["gained_attack_windows"]:
            print(f"  {x['entity']} {x['window']} n4104={x['n4104']} B2={x['b2_tokens']}")
    v = rep["verdict"]
    print("\n" + line)
    if not v["assessable"]:
        print("RESULT: NOT ASSESSABLE - B1 flagged no attack window in this range, so detection")
        print("        loss cannot be measured. Add the relevant attack registries or widen the range.")
    elif v["acceptable_on_range"]:
        print("RESULT: candidate ACCEPTABLE ON THIS RANGE - no B1-flagged attack window lost and")
        print("        background alerts reduced. NOT frozen: review samples, added alerts and")
        print("        protected detections; comparable only if reevaluate_b1.py was faithful here.")
    else:
        why = []
        if not v["no_attack_window_lost"]:
            why.append("loses B1-flagged attack window(s)")
        if not v["reduces_background"]:
            why.append("removes no background alert")
        print("RESULT: candidate NOT acceptable on this range - " + "; ".join(why) + ".")
    print("Note: 'background' = no attack label in the given registries, not verified benign.")
    print(line)


def main():
    ap = argparse.ArgumentParser(description="Offline B1 vs B2-candidate check for rule 100050.")
    ap.add_argument("--start", help="UTC start (receipt timestamp, inclusive)")
    ap.add_argument("--end", help="UTC end (receipt timestamp, exclusive)")
    ap.add_argument("--events-jsonl", help="re-run on a scan saved with --save-events")
    ap.add_argument("--candidate", required=True, help="B2 candidate JSON (token regexes)")
    ap.add_argument("--rules-xml", default=os.path.join(ROOT, "wazuh", "manager", "local_rules.xml"))
    ap.add_argument("--labels", nargs="*", default=[], help="attack registry CSV(s); globs allowed")
    ap.add_argument("--window", default="5min")
    ap.add_argument("--excerpt", type=int, default=0, help="chars of script text in samples (0 = none)")
    ap.add_argument("--sample", type=int, default=10)
    ap.add_argument("--save-events", help="write the scanned 4104 records (JSONL) for offline re-runs")
    ap.add_argument("--out-json", help="write the full report (JSON)")
    a = ap.parse_args()

    if bool(a.events_jsonl) == bool(a.start or a.end):
        sys.exit("ERROR: give either --start/--end (indexer) or --events-jsonl (saved scan), not both/neither")
    if not a.events_jsonl and not (a.start and a.end):
        sys.exit("ERROR: --start and --end are both required when scanning the indexer")

    pattern = B1.read_pattern(a.rules_xml)
    b1_rx = re.compile(pattern, re.IGNORECASE)
    cand, b2_tokens = load_candidate(a.candidate)
    attacks, label_paths = load_labels(a.labels)

    if a.events_jsonl:
        records, source = read_jsonl(a.events_jsonl), f"saved scan {a.events_jsonl}"
    else:
        records, source = fetch(a.start, a.end), f"wazuh-archives-* [{a.start}, {a.end})"
        if a.save_events:
            save_jsonl(records, a.save_events)

    rep = compare(records, b1_rx, b1_alternatives(pattern), b2_tokens, attacks,
                  a.window, a.excerpt, a.sample)
    meta = {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": source, "range": {"start": a.start, "end": a.end}, "window": a.window,
        "rules_xml": {"path": a.rules_xml, "sha256": sha256(a.rules_xml), "b1_pattern": pattern},
        "candidate": {"path": a.candidate, "sha256": sha256(a.candidate),
                      "name": cand.get("name"), "version": cand.get("version"),
                      "tokens": [t["id"] for t in cand["tokens"]]},
        "labels": [{"path": p, "sha256": sha256(p)} for p in label_paths],
        "events_jsonl": ({"path": a.events_jsonl, "sha256": sha256(a.events_jsonl)}
                         if a.events_jsonl else None),
    }
    print_report(rep, meta)
    if a.out_json:
        d = os.path.dirname(a.out_json)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(a.out_json, "w", encoding="utf-8") as f:
            json.dump({"meta": meta, "report": rep}, f, ensure_ascii=False, indent=2)
        print(f"report written: {a.out_json}")
    sys.exit(0 if rep["verdict"]["acceptable_on_range"] else 2)


if __name__ == "__main__":
    main()
