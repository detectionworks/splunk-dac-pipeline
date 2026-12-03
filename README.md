# splunk-dac-pipeline

Detection-as-Code for Splunk: keep detections as reviewable YAML in Git, check every change in CI, and deploy to Splunk automatically.

Most Splunk environments keep their detections as saved searches edited in the web UI. Nobody reviews the changes, nothing is tested, and a typo in a correlation search fails silently. This repo shows a small, readable pipeline that fixes that, and **runs in CI without a Splunk license**.

```mermaid
flowchart LR
    A[Detection YAML<br/>detections/] -->|pull request| B[CI: validate.py]
    B --> C{Schema +<br/>SPL guardrails}
    C -->|errors| D[PR blocked<br/>annotations on the diff]
    C -->|pass| E[Review + merge]
    E -->|main| F[deploy.py<br/>REST API]
    F --> G[(Splunk saved searches)]
```

| Status | Piece |
| --- | --- |
| Done | YAML detection format with a JSON Schema |
| Done | SPL guardrail checks (`validate.py`), GitHub annotations on pull requests |
| Done | 11 example detections (Windows, Sysmon, Endpoint data model, AWS CloudTrail, Okta) |
| Next | `deploy.py`: compile YAML to saved searches, dry-run diff, idempotent apply via REST |
| Later | Replay tests: synthetic attack events run against a containerised Splunk |

## Quick start

```bash
uv sync
uv run python scripts/validate.py            # validate everything in detections/
uv run python scripts/validate.py --strict   # fail on warnings too
uv run pytest                                # unit tests
```

Example output for a broken detection:

```
detections/windows/brute_force_against_single_account.yml: error SPL001 search has no index constraint
detections/windows/brute_force_against_single_account.yml: error ALERT001 alert field 'src' does not appear in the search
1 file, 2 errors, 0 warnings
```

## A detection

```yaml
id: 86699eca-d4d4-4897-ab1b-61b4f49615d4   # stable UUID, never changes
name: Brute Force Against Single Account   # file name must be its snake_case form
description: >-
  A single source fails to log on to one account many times in a short window.
status: production                         # experimental | production | deprecated
severity: medium                           # informational | low | medium | high | critical
mitre_attack: [T1110.001]
data_source: Windows Security event log (4625)
search: |-
  index=wineventlog sourcetype=XmlWinEventLog source="XmlWinEventLog:Security" EventCode=4625
  | stats count, values(Logon_Type) as logon_types, min(_time) as first_seen, max(_time) as last_seen by user, src
  | where count >= 20
schedule: {cron: "*/15 * * * *", earliest: "-15m", latest: now}
throttle: {window: 1h, fields: [user, src]}
alert: {fields: [user, src, count, logon_types, first_seen, last_seen]}
```

The full schema is in [`dac/schema/detection.schema.json`](dac/schema/detection.schema.json).

## Checks

| Rule | Level | What it catches |
| --- | --- | --- |
| `SCHEMA` | error | Missing or unknown fields, bad severity, malformed ATT&CK IDs, cron, time range or throttle window |
| `SPL001` | error | No `index=` constraint |
| `SPL002` | error | `index=*` |
| `SPL003` | error | No `sourcetype=` constraint (not required for `tstats` on a data model) |
| `SPL004` | warning | Leading wildcard in a field value (`CommandLine="*-enc*"`), which can't use the index |
| `SPL005` | warning | `join` or `transaction` |
| `SPL006` | error | `earliest=` / `latest=` inside the search; the schedule owns the time range |
| `ALERT001` | error | An alert field that never appears in the search |
| `ALERT002` | error | A throttle field that isn't an alert field (Splunk can't suppress on a field the results don't have) |
| `NAME001` | error | File name doesn't match the detection name |
| `DUP001` | error | Two detections share an id |

The SPL checks are deliberately simple string heuristics, not a full SPL parser. Constraints inside a subsearch (`[ ... ]`) don't count towards the outer search.

## Adapting it

- **Index and sourcetype names** in the examples (`wineventlog`, `sysmon`, `aws`, `okta`) are placeholders; change them to yours.
- **Field names** assume the Splunk Add-ons for Microsoft Windows, AWS and Okta and the CIM Endpoint data model. Check them against your own data before enabling a detection.
- **Thresholds** are starting points for tuning, not recommendations for your environment.

## How this differs from Splunk's security_content

Splunk's [security_content](https://github.com/splunk/security_content) and its `contentctl` tool build and test Splunk's own published detection library. This repo is for a team's **own** in-house detections: a small pipeline you can read in one sitting and adapt, rather than a content library.

## Layout

```
detections/          one YAML file per detection, grouped by platform
dac/spl_lint.py      SPL guardrail checks
dac/detection.py     schema, alert-field and repo-wide checks
dac/cli.py           the validate command
scripts/validate.py  entry point used by CI
tests/               pytest suite
```
