#!/usr/bin/env python3
r"""
attack_registry.py - Lightweight attack-execution registry for the HomeSOC lab.

Replaces the heavy manual logging in the runbook. It records ONE row per attack
EXECUTION with a stable GUID, timestamps captured at the moment they happen, the
technique/target/params, and the cleanup time. It then consolidates per-machine
registries into one master CSV on the HOST and exports a pipeline-ready file for
build_features.py.

WHAT IT DOES NOT DO (by design, per the project's review):
  - It NEVER decides that an attack "succeeded" or that Wazuh "detected" it.
    Those are effects that must be verified against evidence by a human. The
    only operator-set verdict is `status` (executed / attempted / failed), set
    explicitly at `finish`. Any free-text you add via `annotate` is an operator
    note, not an automated conclusion.
  - It does not run the attack for you. You run the attack; this records it.

TYPICAL FLOW (on the EXECUTOR machine: WIN10, Kali, ...)
  # 1) mint an execution and capture start_utc the instant you begin:
  python attack_registry.py start --technique T1059.001 --target WIN10 \
      --params "powershell -enc <b64>" --note "pilot run"
  # -> prints the GUID, e.g. 7f3c...; status defaults to in_progress

  # 2) when the attack action is finished, capture end_utc and set the verdict:
  python attack_registry.py finish 7f3c... --status executed

  # 3) after you restore the snapshot / clean the host, capture cleanup_end_utc:
  python attack_registry.py cleanup 7f3c...

ON THE HOST (survives VM snapshot restores: the master lives on the HOST, and
every write is preceded by a timestamped backup)
  python attack_registry.py consolidate --master master_registry.csv \
      --inputs win10_registry.csv kali_registry.csv --backup ./registry_backups
  python attack_registry.py export --master master_registry.csv \
      --out attacks_for_pipeline.csv

The export only emits rows that have BOTH start_utc and end_utc, so an unfinished
execution can never break build_features.load_attacks(). Rows whose status is not
`executed` are kept (build_features treats them as EXCLUDED, never benign).

Stdlib only: runs anywhere Python 3.8+ runs (Windows, Kali, HOST). UTC always.
"""
import argparse
import csv
import datetime as dt
import os
import shutil
import sys
import uuid

# Column order is fixed. The first 8 are what build_features.load_attacks reads;
# the rest are operator metadata and are ignored by the pipeline.
FIELDS = [
    "attack_id", "technique_id", "target_host",
    "start_utc", "end_utc", "status",
    "cleanup_end_utc", "excluded_until_utc",
    "executor", "params", "note", "last_update_utc",
]
PIPELINE_FIELDS = FIELDS[:8]
STATUSES = ("in_progress", "executed", "attempted", "failed")


def now_utc():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hostname():
    import platform
    return platform.node() or "unknown"


def read_rows(path):
    if not path or not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader((ln for ln in f if not ln.lstrip().startswith("#"))))
    # normalize to the full schema (older files may lack newer columns)
    for r in rows:
        for k in FIELDS:
            r.setdefault(k, "")
    return rows


def write_rows(path, rows):
    tmp = path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in FIELDS})
    os.replace(tmp, path)  # atomic on the same filesystem


def find(rows, attack_id):
    for r in rows:
        if r.get("attack_id") == attack_id:
            return r
    return None


def cmd_start(a):
    rows = read_rows(a.file)
    aid = a.id or str(uuid.uuid4())
    if find(rows, aid):
        sys.exit(f"ERROR: attack_id already exists in {a.file}: {aid}")
    if a.status not in STATUSES:
        sys.exit(f"ERROR: --status must be one of {STATUSES}")
    row = {k: "" for k in FIELDS}
    row.update({
        "attack_id": aid,
        "technique_id": a.technique,
        "target_host": a.target or "",
        "start_utc": a.at or now_utc(),
        "end_utc": "",
        "status": a.status,
        "executor": a.executor or hostname(),
        "params": a.params or "",
        "note": a.note or "",
        "last_update_utc": now_utc(),
    })
    rows.append(row)
    write_rows(a.file, rows)
    print(aid)  # stdout = the GUID, so you can capture it in a variable
    sys.stderr.write(f"started {aid} ({a.technique}) start_utc={row['start_utc']} -> {a.file}\n")


def _update(a, **changes):
    rows = read_rows(a.file)
    r = find(rows, a.id)
    if not r:
        sys.exit(f"ERROR: attack_id not found in {a.file}: {a.id}")
    r.update(changes)
    r["last_update_utc"] = now_utc()
    write_rows(a.file, rows)
    return r


def cmd_finish(a):
    if a.status not in ("executed", "attempted", "failed"):
        sys.exit("ERROR: --status at finish must be executed | attempted | failed "
                 "(this is the operator's verdict, never inferred).")
    r = _update(a, end_utc=(a.at or now_utc()), status=a.status)
    sys.stderr.write(f"finished {a.id}: end_utc={r['end_utc']} status={r['status']}\n")


def cmd_cleanup(a):
    r = _update(a, cleanup_end_utc=(a.at or now_utc()))
    sys.stderr.write(f"cleanup {a.id}: cleanup_end_utc={r['cleanup_end_utc']}\n")


def cmd_annotate(a):
    changes = {}
    if a.note is not None:
        changes["note"] = a.note
    if a.excluded_until is not None:
        changes["excluded_until_utc"] = a.excluded_until
    if not changes:
        sys.exit("ERROR: nothing to annotate (pass --note and/or --excluded-until).")
    _update(a, **changes)
    sys.stderr.write(f"annotated {a.id}\n")


def cmd_show(a):
    rows = read_rows(a.file)
    if not rows:
        print(f"(no rows in {a.file})")
        return
    cols = ["attack_id", "technique_id", "target_host", "start_utc", "end_utc",
            "status", "cleanup_end_utc"]
    print("  ".join(cols))
    for r in rows:
        rid = r.get("attack_id", "")
        short = (rid[:8] + "...") if len(rid) > 11 else rid
        print("  ".join([short] + [str(r.get(c, "")) for c in cols[1:]]))


def _latest(a_row, b_row):
    """Pick the row updated more recently (last_update_utc); ties keep the first."""
    return b_row if (b_row.get("last_update_utc", "") > a_row.get("last_update_utc", "")) else a_row


def cmd_consolidate(a):
    master = read_rows(a.master)
    by_id = {}
    order = []
    for r in master:
        by_id[r["attack_id"]] = r
        order.append(r["attack_id"])
    merged_in, updated = 0, 0
    for src in a.inputs:
        for r in read_rows(src):
            aid = r.get("attack_id", "")
            if not aid:
                continue
            if aid in by_id:
                before = by_id[aid]
                by_id[aid] = _latest(before, r)
                if by_id[aid] is not before:
                    updated += 1
            else:
                by_id[aid] = r
                order.append(aid)
                merged_in += 1
    # back up the existing master BEFORE overwriting (survives snapshot restore
    # because the master and its backups live on the HOST, not in a VM).
    if os.path.exists(a.master) and a.backup:
        os.makedirs(a.backup, exist_ok=True)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dst = os.path.join(a.backup, f"{os.path.basename(a.master)}.{stamp}.bak")
        shutil.copy2(a.master, dst)
        sys.stderr.write(f"backup -> {dst}\n")
    out = [by_id[aid] for aid in order]
    write_rows(a.master, out)
    in_prog = sum(1 for r in out if r.get("status") == "in_progress")
    sys.stderr.write(
        f"consolidated: {len(out)} rows in {a.master} "
        f"(+{merged_in} new, {updated} updated; {in_prog} still in_progress)\n")


def cmd_export(a):
    rows = read_rows(a.master)
    ready, skipped = [], 0
    for r in rows:
        if r.get("start_utc") and r.get("end_utc"):
            ready.append(r)
        else:
            skipped += 1
    tmp = a.out + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=PIPELINE_FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in ready:
            w.writerow({k: r.get(k, "") for k in PIPELINE_FIELDS})
    os.replace(tmp, a.out)
    sys.stderr.write(
        f"exported {len(ready)} pipeline rows -> {a.out} "
        f"(skipped {skipped} without start+end). "
        f"Feed this to build_features.py --attacks.\n")


def build_parser():
    p = argparse.ArgumentParser(description="HomeSOC attack-execution registry (UTC).")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_file(sp, default="attack_registry.csv"):
        sp.add_argument("--file", default=default, help="local registry CSV (default: %(default)s)")

    s = sub.add_parser("start", help="mint an execution and capture start_utc")
    add_file(s)
    s.add_argument("--technique", required=True, help="MITRE technique id, e.g. T1059.001")
    s.add_argument("--target", help="target host (matches target_host/entity names)")
    s.add_argument("--params", help="command/args actually run (free text)")
    s.add_argument("--note", help="operator note (not a verdict)")
    s.add_argument("--status", default="in_progress", help=f"one of {STATUSES} (default: in_progress)")
    s.add_argument("--executor", help="executor label (default: this hostname)")
    s.add_argument("--id", help="use this attack_id instead of a new GUID")
    s.add_argument("--at", help="override start_utc (ISO8601 UTC, e.g. 2026-11-17T20:00:00Z)")
    s.set_defaults(fn=cmd_start)

    s = sub.add_parser("finish", help="capture end_utc and set the operator verdict")
    add_file(s)
    s.add_argument("id")
    s.add_argument("--status", required=True, help="executed | attempted | failed")
    s.add_argument("--at", help="override end_utc (ISO8601 UTC)")
    s.set_defaults(fn=cmd_finish)

    s = sub.add_parser("cleanup", help="capture cleanup_end_utc")
    add_file(s)
    s.add_argument("id")
    s.add_argument("--at", help="override cleanup_end_utc (ISO8601 UTC)")
    s.set_defaults(fn=cmd_cleanup)

    s = sub.add_parser("annotate", help="add an operator note / excluded_until (no verdicts)")
    add_file(s)
    s.add_argument("id")
    s.add_argument("--note")
    s.add_argument("--excluded-until", dest="excluded_until", help="excluded_until_utc (ISO8601 UTC)")
    s.set_defaults(fn=cmd_annotate)

    s = sub.add_parser("show", help="print the local registry")
    add_file(s)
    s.set_defaults(fn=cmd_show)

    s = sub.add_parser("consolidate", help="[HOST] merge per-machine registries into the master")
    s.add_argument("--master", required=True, help="master CSV on the HOST")
    s.add_argument("--inputs", nargs="+", required=True, help="per-machine registry CSVs")
    s.add_argument("--backup", help="dir to copy the master into before overwriting")
    s.set_defaults(fn=cmd_consolidate)

    s = sub.add_parser("export", help="[HOST] write a pipeline-ready attacks CSV")
    s.add_argument("--master", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_export)
    return p


def main():
    a = build_parser().parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
