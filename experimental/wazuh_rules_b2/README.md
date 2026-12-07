# B2 — experimental tuning of the B1 rules (NOT the lab configuration)

B2 is the **same rule set as B1, only tuned**. No rule is added per attack. The frozen lab
rules stay in `wazuh/manager/local_rules.xml` and `suricata/custom.rules` and are not
modified by anything in this folder.

| File | Purpose |
|---|---|
| `candidate_100050.json` | Candidate v0.1 for rule 100050 (4104 `scriptBlockText`), as **data**. Kept for traceability. |
| `candidate_100050_v0.2.json` | Candidate v0.2: v0.1 minus the tokens that added background alerts on the development ranges (see `changes_from_v0.1` inside). |

## How a candidate is checked

`ml/eval/reevaluate_b2.py` re-applies B1 (read from the committed rules file) and the
candidate side by side on the archived 4104 events, and reports removed / added alerts,
attack windows lost or gained, and per-token counts by window class
(attack / excluded / background). A candidate is *acceptable on a range* only if B1
flagged at least one attack window there, B2 loses none, and B2 removes background alerts.

Rules of use:

1. Run `ml/eval/reevaluate_b1.py` on the same range first; B2 results are comparable only if
   the B1 reproduction is faithful.
2. Use development / calibration data only. The reserved test sessions are never used to tune.
3. Keep reports and saved scans (`--out-json`, `--save-events`) outside the repository: they
   contain lab telemetry.
4. Nothing here is frozen. Freezing B2 means: fixing the candidate version, translating it to a
   Wazuh rule (e.g. a `pcre2` field match with the same semantics), and re-checking that the
   deployed rule reproduces the offline result — in its own commit, before the reserved test.
