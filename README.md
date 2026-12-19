# Cortex Cloud - Bulk Replace Custom Cloud Security Rules

Deletes, patches, or creates custom detection rules in a Cortex Cloud tenant
from a single JSON manifest, using the public Detection Rules Management API
(`/public_api/v1/rule`). No bulk endpoint exists server-side, so the script
issues one HTTP call per rule, with retry/backoff on rate limits.

Typical use case: cleaning up custom rules left over from a Prisma Cloud →
Cortex Cloud migration.

Dependency: `pip install requests` (Python 3.8+).

---

## 1. Files

| File | Purpose |
|---|---|
| `cortex_bulk_replace_rules.py` | The script. Self-contained, no other files required to run it. |
| `manifest.example.json` | Example manifest, copy it and edit for your own rules. |

---

## 2. Create the role and API key

1. **Settings → Configurations → Integrations → Roles → New Role.**
2. Enable only **Cloudsec → Rules → Edit**. Leave everything else disabled.
3. Name it (e.g. `cloudsec-rules-bulk-edit`) and save.
4. **Settings → Configurations → Integrations → API Keys → New Key.**
5. Type: **Standard**. Role: the one created above. Generate, then copy
   the key immediately — it's shown once.
6. Note the FQDN shown next to the key: `https://api-<tenant>.xdr.<region>.paloaltonetworks.com`.
   You only need the part **after** `api-`.

```bash
export CORTEX_FQDN="your-tenant.xdr.us.paloaltonetworks.com"   # no "api-" prefix
export CORTEX_API_KEY_ID="123"
export CORTEX_API_KEY="the-long-secret-string"
export CORTEX_AUTH_MODE="standard"
```

When you're done running the script, revoke the key: **Settings →
Configurations → Integrations → API Keys**, find it, revoke/delete it.

---

## 3. Quick start

```bash
# 1. Confirm credentials and the API work end to end. Creates one disabled
#    throwaway rule, reads it, patches it, deletes it, confirms the delete
#    stuck. Touches nothing else in the tenant.
python cortex_bulk_replace_rules.py --selftest

# 2. Read-only: learn this tenant's actual rule format before writing a
#    manifest. Dumps matching rules' name/asset_types/severity/query/labels.
python cortex_bulk_replace_rules.py --export current_rules.json --filter "prisma_cloud_copy"
# Open current_rules.json and copy the "query" structure of a rule close to
# what you want to create, instead of writing XQL from scratch.

# 3. Write your manifest (copy manifest.example.json and edit it).

# 4. Dry run. Prints the plan, makes no create/update/delete calls. Still
#    needs working credentials: it makes read-only search calls to resolve
#    rule names to IDs and to check for name collisions.
python cortex_bulk_replace_rules.py --manifest manifest.json

# 5. Review the printed plan, then apply it for real.
python cortex_bulk_replace_rules.py --manifest manifest.json --execute

# 6. Check the CSV report (default: bulk_replace_report.csv) — one row per
#    rule: created / updated / deleted / skipped_not_found / error.
```

For the first real run, put 2-3 rules in the manifest, `--execute`, verify
them in the console, then fill in the rest.

---

## 4. Manifest format

One JSON file, up to three arrays: `delete`, `update`, `create`. All optional.
A given rule name should appear in only one of them per run.

```json
{
  "delete": [
    { "name": "Exact rule name to remove" }
  ],
  "update": [
    {
      "name": "Exact rule name to patch",
      "patch": { "severity": "low" }
    }
  ],
  "create": [
    {
      "name": "New rule name",
      "rule_class": "config",
      "asset_types": ["AWS_EBS_VOLUME"],
      "severity": "high",
      "description": "What this rule flags and why.",
      "query": { "xql": "dataset = asset_inventory\n| filter ..." },
      "labels": ["optional-label"],
      "enabled": true
    }
  ]
}
```

### `delete`

| Field | Required | Notes |
|---|---|---|
| `name` | yes (or `rule_id`) | Matched exactly against existing rule names. |
| `rule_id` | no | Skip the name lookup if you already know the ID. |

If no matching rule is found, the entry is skipped, not an error (it may
already be gone from an earlier run). The API itself refuses to delete
system/built-in rules — only custom rules can be removed.

### `update`

| Field | Required | Notes |
|---|---|---|
| `name` / `rule_id` | yes | Same resolution as `delete`. |
| `patch` | yes | Only the fields to change, e.g. `{"query": {"xql": "..."}}`, `{"severity": "low"}`, `{"enabled": false}`. |

Use this for a one-field fix on a rule that's otherwise correct, instead of
deleting and recreating it — it preserves the rule's ID, creation date, and
any references to it.

### `create`

Close to a raw API payload. Required fields:

| Field | Type | Notes |
|---|---|---|
| `name` | string | Must be unique in the tenant. |
| `rule_class` | string | `"config"` for CSPM/posture rules. Required on create, even though the public API reference marks it optional there — see section 6. |
| `asset_types` | array | Exactly one exact asset-type value, e.g. `"AWS_EBS_VOLUME"`, `"AWS_LOAD_BALANCER"` — not a generic `"aws"`. Get the real values for this tenant via `--export`. |
| `severity` | string | `low`, `medium`, `high`, `critical`, or `informational`. |
| `query` | object | `{"xql": "<query>"}` — see section 5 for the language. |

Optional: `description`, `labels` (array of strings), `enabled` (boolean,
default `true`), `compliance_metadata`.

A `create` entry whose `name` already exists is skipped by default (nothing
is overwritten). Pass `--replace-existing` to delete the existing rule with
that name first, then create the new one.

---

## 5. Query syntax

A working rule query, copied from a real tenant:

```
dataset = asset_inventory
| filter xdm.asset.provider = "AWS" and xdm.asset.type.id = "AWS_EBS_VOLUME"
| alter encrypted = json_extract_scalar(xdm.asset.raw_fields, "$.Platform Discovery.Encrypted")
| filter encrypted = "false"
| fields xdm.asset.id as asset_id, xdm.asset.type.id as asset_type_id
```

Pattern:
- Start from `dataset = asset_inventory`.
- Filter on `xdm.asset.provider` and `xdm.asset.type.id` (the exact enum
  value, matching `asset_types`).
- Pull provider-specific fields with `json_extract_scalar(xdm.asset.raw_fields, "$.Platform Discovery.<Field>")`.
- End with `| fields xdm.asset.id as asset_id, xdm.asset.type.id as asset_type_id`.

Don't write this from scratch for a new rule: use `--export` to pull 2-3 real
rules with the same `asset_types` and copy their query structure.

---

## 6. API behavior not covered by the public reference

- **`rule_class` is required on `POST /rule` (create)**, not only on
  `PATCH /rule/{id}` (update). The reference calls the create-time field
  `class` and marks it optional; the real field name is `rule_class` in
  both cases, and it's required on both.
- **No bulk/batch endpoint exists** for rules. This script makes one HTTP
  call per rule and retries on `429`/`500`/`502`/`503` with exponential
  backoff. Fine for a few dozen rules; expect a few minutes for hundreds.

---

## 7. Troubleshooting

| You see | Means | Fix |
|---|---|---|
| `Missing required environment variable: 'CORTEX_FQDN'` | Env vars not set in this shell session | Re-export them (section 2) — they don't persist across terminal sessions. |
| `HTTP 401` / `403` | Bad key, bad key ID, or the role is missing the Edit permission | Re-check the key/key ID and the role's permissions (section 2). |
| `HTTP 400: rule_class is required` | `create` entry missing `rule_class` | Add `"rule_class": "config"`. |
| `HTTP 400: invalid query` | `query.xql` syntax error | Check section 5; compare with an exported real rule. |
| `HTTP 409` | A rule with that `name` already exists | Use `--replace-existing`, or pick a different name. |
| `skipped_not_found` in the CSV report | `delete`/`update` target name doesn't exist | Not an error — rule may already be gone. Check spelling if unexpected. |
| `HTTP 429` repeatedly, then failure | Rate limit, retries exhausted | Re-run — already-applied rules report `skipped_exists` / `skipped_not_found` and won't be re-applied. |

---

## 8. Safety notes

- Dry run is the default — nothing is created/updated/deleted until
  `--execute` is passed.
- Every run writes a CSV report (`--report <path>`, default
  `bulk_replace_report.csv`) with one row per rule and its outcome — keep
  these as an audit trail.
- Only custom rules can be deleted; the API rejects deleting system/built-in
  rules, so a wrong name in `delete` fails safely instead of removing the
  wrong thing.
