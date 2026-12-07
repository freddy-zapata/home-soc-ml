# ml/

Machine learning pipeline for the Home SOC: export events from the Wazuh indexer, build
per-host, per-window features, train an anomaly detector and score new windows.

> **Status: prototype — not used for results yet.**
> The fixes from an independent code review are applied, the export and feature pipeline has run end
> to end on a real slice of lab data, and a reproducible test script covers the fixes. Training,
> scoring and notifications are still missing. Each further fix lands in its own commit.
>
> History note: the version that was originally reviewed was never committed. Commit `7908980`
> already contains the first round of fixes, even though its message describes it as the
> prototype with known defects.

## Contents

| Path | What it does | Status |
|---|---|---|
| `export/export_wazuh.py` | Exports `wazuh-archives-*` events for a UTC range `[start, end)` to a Parquet file | Validated on real lab data |
| `features/build_features.py` | Builds features per (host, 5-minute window) and prints a readiness report | Validated on real lab data |
| `features/FEATURES.md` | Versioned list of model features (must match `MODEL_FEATURES` in the code) | v2 |
| `features/coverage_report.py` | Per-day coverage manifest (windows with host / Suricata / other data); coverage = windows with data, not elapsed time | Working |
| `eval/reevaluate_b1.py` | Offline concordance of B1 (rules 100050 and 9000001) re-derived from archives vs emitted alerts | Working |
| `eval/reevaluate_b2.py` | Offline comparison of B1 and a B2 candidate (`experimental/wazuh_rules_b2/`) on archived 4104 events | Working; candidates not frozen |
| `models/train_explore.py` | Exploratory Isolation Forest on the benign train partition (by date; reserved sessions untouched) | Exploratory only |
| `tools/attack_registry.py` | Attack execution registry: start / finish / cleanup / consolidate / export | Working |
| `tests/test_pipeline.py` | Reproducible tests for the review fixes (synthetic events, no lab access needed) | Passing |
| `tests/test_export_duplicates.py` | Reindexed-event regression tests, provenance, audit output and failure handling | Offline tests |
| `tests/test_reevaluate_b2.py` | Tests for the B2 candidate checker (synthetic events) | Passing |
| `archive/` | Versions exactly as reviewed on 2026-10-26 (do not run) | Frozen |
| `requirements.txt` | Python dependencies (not pinned yet) | Prototype |

Only an exploratory Isolation Forest exists; the final models, scoring (FastAPI) and notifications
are not written yet. Some code comments and messages
are still in Spanish; they will be translated to English in a separate commit.

## Review findings and status

| Finding | Status |
|---|---|
| Features grouped only by time window, mixing hosts | Fixed in code: grouped by `agent_id` and window |
| Missing labels file silently ignored | Fixed in code: error if `--labels` is given and the file does not exist |
| Labelling with `<= end` marked one extra window | Fixed in code: half-open overlap `[start, end)` |
| "Hours covered" computed as time between first and last window | Fixed in code: report shows windows with data; real coverage comes from the session manifest |
| Rule-derived columns used as model inputs | Fixed in code: renamed with `diag_` prefix and excluded from `MODEL_FEATURES` |
| Event IDs not tied to their Windows channel | Fixed in code: Sysmon 1 and Security 4624/4625 matched by channel (4104 by event ID only) |
| Scroll responses not checked; partial exports possible | Fixed in code: every response is validated and no output file is written on error |
| Suricata DNS v3 fields not extracted | Fixed in code: v2 and v3 query names |
| Bytes summed from both `alert` and `flow` records | Fixed in code: bytes only from `flow` events |
| `available_at`, `agent.id` and `flow_id` not stored | Fixed in code |

## Running

The indexer is not exposed to the network: reach it through an SSH tunnel to the Wazuh VM.

```powershell
# Host Windows, terminal 1: keep the tunnel open
ssh -L 9200:localhost:9200 <user>@WAZUH_MANAGER_IP

# Host Windows, terminal 2
$env:WAZUH_HOST = "https://localhost:9200"
$env:WAZUH_PASS = "<indexer password>"
python ml/export/export_wazuh.py --start 2026-10-26T18:30:00Z --end 2026-10-27T00:00:00Z --out data/raw.parquet
python ml/features/build_features.py --in data/raw.parquet --out data/features.parquet --labels data/attack_windows.csv
```

Tests (only need `pandas`, `pyarrow` and `requests`):

```powershell
python ml/tests/test_pipeline.py
python ml/tests/test_export_duplicates.py
python ml/tests/test_reevaluate_b2.py
```

Exit code 0 means all tests passed.

## Reindexed documents and export provenance

The exporter counts an exact replay once, before reducing events to model columns.
It hashes the complete canonical `_source` (SHA-256, sorted JSON keys) and merges
only equal hashes when manager name, agent ID, Wazuh event `id`, receipt `timestamp`
and `location` are nonempty strings. Different content, receipt times or identities
remain separate. A Wazuh `id` alone is **not** a unique event key. Events lacking
the required identity are retained and counted as unverified, not silently removed.
This conservative policy handles exact reindexing; it does not merge a new manager
receipt of the same endpoint event, or documents with changed enrichment fields.

Each retained raw row has `meta_source_sha256`, `meta_document_refs` (JSON with all
index/document IDs), `meta_document_copies`, `meta_wazuh_id`, `meta_manager`,
`meta_win_record_id` and `meta_win_process_guid`. These are provenance columns,
not model features. Full original content remains in the source/index; the hash
and document references allow comparison without putting full event text in the
feature table. Nothing is deleted from Wazuh, and no lab configuration is changed.

The usual export command now also writes `<output>.audit.json` with policy, range,
documents read, noise documents, exact duplicates, retained events, missing-identity
count and Parquet SHA-256. Counts reconcile as:
`documents_read = noise_documents + duplicate_documents + exported_events`.
Noise counts include all noise copies; duplicate counts concern non-noise events.
An existing Parquet or audit file is refused: choose a new `--out` to preserve evidence.
The CLI still accepts the same arguments, and `run_export` still returns
`(dataframe, retained_count, noise_count)`; audit details also live in DataFrame attrs.

Earlier exports are not repaired automatically. Compare with original manager logs
or re-export under a new name, then rebuild features; never merge old and corrected
copies into one dataset. This protection operates within one export, including all
scroll pages, not across separately exported overlapping intervals. Manager receipt
`timestamp` remains `available_at`; it is not an independently measured index-arrival
or notification-delivery time. Fixing export counts does not establish the root cause
of duplicate indexing or repair corrupt source logs.

## Attack registry

`data/attack_windows_template.csv` follows the v0.2 schema: one row per attack execution with its
Atomic test GUID, target host, `status` (`attempted`, `executed`, `failed`) and cleanup/exclusion
times. Only `executed` rows produce `label = 1`, and only for the target host. Preparation, cleanup,
attempted and failed periods are excluded from both classes.

## Data and secrets

- No data, models or credentials are stored in the repository (see the root `.gitignore`).
- The indexer password is read from the `WAZUH_PASS` environment variable; the host from `WAZUH_HOST`.
- `WAZUH_MANAGER_IP` is a placeholder: set `WAZUH_HOST` to the address of your Wazuh indexer.
- All times are UTC (ISO 8601). Features use the **event time**, not the Wazuh ingestion time.
- Labels always come from the attack execution log, never from Wazuh alerts.
