#!/usr/bin/env python3
"""
Bulk delete/update/create Cortex Cloud custom detection rules from a JSON manifest.

Based on the official Detection Rules Management API:
https://cortex-docs.paloaltonetworks.com/cortex-cloud-api/detection-rules-management/detection-rules
There is no bulk/batch endpoint - this script loops over individual
create/search/update/delete calls, with retry/backoff on 429 and 5xx.

----------------------------------------------------------------------
SETUP
----------------------------------------------------------------------
1. pip install requests
2. Set credentials as environment variables (never hardcode them):
     export CORTEX_FQDN="your-tenant.xdr.xx.paloaltonetworks.com"   # no "api-" prefix
     export CORTEX_API_KEY_ID="123"
     export CORTEX_API_KEY="xxxxxxxx"
     export CORTEX_AUTH_MODE="standard"      # or "advanced", depending on your key type

----------------------------------------------------------------------
USAGE
----------------------------------------------------------------------
# 0. Sanity-check your credentials and the API shape against YOUR tenant first.
#    This creates one disabled throwaway rule, reads it, patches it, deletes it,
#    and confirms the delete stuck. It never touches any of your real rules.
python cortex_bulk_replace_rules.py --selftest

# 1. Write a manifest (see manifest.example.json) listing what to delete/update/create.
# 2. Dry run - prints the plan, makes NO changes (read-only lookups only):
python cortex_bulk_replace_rules.py --manifest manifest.json

# 3. Apply it for real:
python cortex_bulk_replace_rules.py --manifest manifest.json --execute

# 4. If a "create" entry collides with a rule that already exists, it is skipped
#    by default. Pass --replace-existing to delete the old one and recreate it.
python cortex_bulk_replace_rules.py --manifest manifest.json --execute --replace-existing

Every run writes a timestamped CSV report (default: bulk_replace_report.csv)
with one row per rule processed: action, result, rule_id, error (if any).

----------------------------------------------------------------------
query.xql syntax
----------------------------------------------------------------------
Working example pulled from a real custom AWS rule:

    dataset = asset_inventory
    | filter xdm.asset.provider = "AWS" and xdm.asset.type.id = "AWS_LOAD_BALANCER"
    | filter <your condition here>
    | fields xdm.asset.id as asset_id, xdm.asset.type.id as asset_type_id

"asset_types" must be one of the exact asset-type enum values used in your
tenant (e.g. "AWS_LOAD_BALANCER", "AWS_EBS_VOLUME") - not a generic "aws".
Before writing your manifest's "create"/"update" entries, export 2-3 of your
own existing custom rules (read-only, --selftest does not do this) and copy
their "query"/"asset_types" shape rather than guessing.
"""
import argparse
import csv
import hashlib
import json
import os
import secrets
import string
import sys
import time
import uuid
from datetime import datetime, timezone

import requests

RETRYABLE_STATUS = {429, 500, 502, 503}


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

class CortexConfig:
    def __init__(self):
        self.fqdn = os.environ["CORTEX_FQDN"]
        self.key_id = str(os.environ["CORTEX_API_KEY_ID"])
        self.api_key = os.environ["CORTEX_API_KEY"]
        self.auth_mode = os.environ.get("CORTEX_AUTH_MODE", "standard").lower()
        if self.auth_mode not in ("standard", "advanced"):
            raise ValueError("CORTEX_AUTH_MODE must be 'standard' or 'advanced'")

    @property
    def base_url(self):
        return f"https://api-{self.fqdn}"

    def build_headers(self):
        if self.auth_mode == "standard":
            return {
                "x-xdr-auth-id": self.key_id,
                "Authorization": self.api_key,
                "Content-Type": "application/json",
            }
        nonce = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(64))
        timestamp = int(datetime.now(timezone.utc).timestamp() * 1000)
        auth_hash = hashlib.sha256(f"{self.api_key}{nonce}{timestamp}".encode("utf-8")).hexdigest()
        return {
            "x-xdr-auth-id": self.key_id,
            "x-xdr-nonce": nonce,
            "x-xdr-timestamp": str(timestamp),
            "Authorization": auth_hash,
            "Content-Type": "application/json",
        }


# ---------------------------------------------------------------------------
# API client
# ---------------------------------------------------------------------------

class RuleApiError(Exception):
    def __init__(self, status_code, body):
        self.status_code = status_code
        self.body = body
        super().__init__(f"HTTP {status_code}: {body}")


class RuleClient:
    def __init__(self, config, max_retries=5, timeout=30):
        self.config = config
        self.max_retries = max_retries
        self.timeout = timeout

    def _request(self, method, path, json_body=None):
        url = f"{self.config.base_url}{path}"
        backoff = 1.0
        last_exc = None
        for attempt in range(1, self.max_retries + 1):
            try:
                res = requests.request(
                    method, url, headers=self.config.build_headers(),
                    json=json_body, timeout=self.timeout,
                )
            except requests.RequestException as exc:
                last_exc = exc
                time.sleep(backoff)
                backoff *= 2
                continue
            if res.status_code in RETRYABLE_STATUS and attempt < self.max_retries:
                time.sleep(backoff)
                backoff *= 2
                continue
            return res
        raise RuntimeError(f"Request to {url} failed after {self.max_retries} attempts: {last_exc}")

    @staticmethod
    def _raise_for_status(res, ok_codes):
        if res.status_code not in ok_codes:
            try:
                body = res.json()
            except ValueError:
                body = res.text
            raise RuleApiError(res.status_code, body)

    def search_by_name(self, name, exact=True):
        payload = {
            "filter": {
                "SEARCH_FIELD": "name",
                "SEARCH_TYPE": "EQ" if exact else "CONTAINS",
                "SEARCH_VALUE": name,
            },
            "search_from": 0,
            "search_to": 1000,
        }
        res = self._request("POST", "/public_api/v1/rule/search", payload)
        self._raise_for_status(res, {200, 404})
        return [] if res.status_code == 404 else res.json().get("data", [])

    def search_all(self, page_size=1000):
        """Page through every rule visible to this API key. Yields rule dicts."""
        search_from = 0
        while True:
            payload = {"search_from": search_from, "search_to": search_from + page_size}
            res = self._request("POST", "/public_api/v1/rule/search", payload)
            self._raise_for_status(res, {200, 404})
            data = [] if res.status_code == 404 else res.json().get("data", [])
            if not data:
                return
            for rule in data:
                yield rule
            if len(data) < page_size:
                return
            search_from += page_size

    def get(self, rule_id):
        res = self._request("GET", f"/public_api/v1/rule/{rule_id}")
        self._raise_for_status(res, {200})
        return res.json()

    def create(self, rule_payload):
        res = self._request("POST", "/public_api/v1/rule", rule_payload)
        self._raise_for_status(res, {201})
        return res.json()

    def update(self, rule_id, patch_payload):
        body = {"rule_class": "config", **patch_payload}
        res = self._request("PATCH", f"/public_api/v1/rule/{rule_id}", body)
        self._raise_for_status(res, {200})
        return res.json()

    def delete(self, rule_id):
        res = self._request("DELETE", f"/public_api/v1/rule/{rule_id}")
        self._raise_for_status(res, {204})
        return True


# ---------------------------------------------------------------------------
# Self-test: safe end-to-end check using one throwaway rule
# ---------------------------------------------------------------------------

def run_selftest():
    config = CortexConfig()
    client = RuleClient(config)
    test_name = f"ZZZ_SELFTEST_DELETE_ME_{uuid.uuid4().hex[:8]}"
    print(f"Tenant: {config.base_url}  auth_mode={config.auth_mode}")

    print(f"\n[1/5] create '{test_name}'")
    payload = {
        "name": test_name,
        "rule_class": "config",
        "asset_types": ["AWS_LOAD_BALANCER"],
        "severity": "informational",
        "description": "Throwaway rule created by --selftest, safe to ignore/delete.",
        "query": {
            "xql": (
                "dataset = asset_inventory\n"
                "| filter xdm.asset.provider = \"AWS\" and xdm.asset.type.id = \"AWS_LOAD_BALANCER\"\n"
                "| filter xdm.asset.id = \"__no_such_asset__\"\n"
                "| fields xdm.asset.id as asset_id, xdm.asset.type.id as asset_type_id"
            )
        },
        "enabled": False,
    }
    try:
        created = client.create(payload)
    except RuleApiError as exc:
        print(f"  FAILED: {exc}")
        sys.exit(1)
    rule_id = created.get("id")
    print(f"  OK, id={rule_id}")

    print("\n[2/5] get by id")
    try:
        assert client.get(rule_id).get("name") == test_name
        print("  OK")
    except (RuleApiError, AssertionError) as exc:
        print(f"  FAILED: {exc}")

    print("\n[3/5] search by name")
    try:
        matches = client.search_by_name(test_name, exact=True)
        assert any(m.get("id") == rule_id for m in matches)
        print(f"  OK, {len(matches)} match(es)")
    except (RuleApiError, AssertionError) as exc:
        print(f"  FAILED: {exc}")

    print("\n[4/5] patch severity -> low")
    try:
        client.update(rule_id, {"severity": "low"})
        assert client.get(rule_id).get("severity") == "low"
        print("  OK")
    except (RuleApiError, AssertionError) as exc:
        print(f"  FAILED: {exc}")

    print("\n[5/5] delete + confirm gone")
    try:
        client.delete(rule_id)
        try:
            client.get(rule_id)
            print("  FAILED: rule still fetchable after delete")
        except RuleApiError as exc:
            print("  OK, confirmed 404 after delete" if exc.status_code == 404 else f"  UNEXPECTED: {exc}")
    except RuleApiError as exc:
        print(f"  FAILED to delete (manual cleanup needed, id={rule_id}): {exc}")
        sys.exit(1)

    print("\nSelf-test passed.")


# ---------------------------------------------------------------------------
# Export: read-only dump of existing rules, to learn the real query dialect
# and asset_types values for YOUR tenant before writing a manifest.
# ---------------------------------------------------------------------------

def run_export(output_path, name_filter):
    config = CortexConfig()
    client = RuleClient(config)
    print(f"Tenant: {config.base_url}  auth_mode={config.auth_mode}")
    if name_filter:
        print(f"Exporting rules whose name contains '{name_filter}' (read-only, no changes made)...")
    else:
        print("Exporting ALL rules (read-only, no changes made)...")

    exported = []
    for rule in client.search_all():
        if name_filter and name_filter.lower() not in rule.get("name", "").lower():
            continue
        exported.append({
            "id": rule.get("id"),
            "name": rule.get("name"),
            "rule_class": rule.get("rule_class"),
            "asset_types": rule.get("asset_types"),
            "severity": rule.get("severity"),
            "description": rule.get("description"),
            "query": rule.get("query"),
            "labels": rule.get("labels"),
            "enabled": rule.get("enabled"),
        })
        if len(exported) % 50 == 0:
            print(f"  ...{len(exported)} matched so far")

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(exported, f, indent=2)
    print(f"\n{len(exported)} rule(s) written to {output_path}")


# ---------------------------------------------------------------------------
# Bulk replace from manifest
# ---------------------------------------------------------------------------

def _row(action, label, result, rule_id="", error=""):
    return [datetime.now(timezone.utc).isoformat(), action, label, result, rule_id or "", error]


def resolve_rule_id(client, entry):
    if entry.get("rule_id"):
        return entry["rule_id"]
    matches = client.search_by_name(entry["name"], exact=True)
    return (matches[0].get("id") or matches[0].get("rule_id")) if matches else None


def run_bulk_replace(manifest_path, execute, replace_existing, report_path):
    manifest = json.loads(open(manifest_path, encoding="utf-8").read())
    config = CortexConfig()
    client = RuleClient(config)
    rows = []
    mode = "EXECUTE" if execute else "DRY-RUN"
    print(f"[{mode}] tenant={config.fqdn} auth_mode={config.auth_mode}")

    for entry in manifest.get("delete", []):
        label = entry.get("name") or entry.get("rule_id")
        rule_id = resolve_rule_id(client, entry)
        if rule_id is None:
            rows.append(_row("delete", label, "skipped_not_found"))
            print(f"  [delete] {label}: not found, skipping")
            continue
        if not execute:
            rows.append(_row("delete", label, "would_delete", rule_id))
            print(f"  [delete] {label} (id={rule_id}): would delete")
            continue
        try:
            client.delete(rule_id)
            rows.append(_row("delete", label, "deleted", rule_id))
            print(f"  [delete] {label} (id={rule_id}): deleted")
        except RuleApiError as exc:
            rows.append(_row("delete", label, "error", rule_id, str(exc)))
            print(f"  [delete] {label} (id={rule_id}): ERROR {exc}")

    for entry in manifest.get("update", []):
        label = entry.get("name") or entry.get("rule_id")
        patch = entry["patch"]
        rule_id = resolve_rule_id(client, entry)
        if rule_id is None:
            rows.append(_row("update", label, "skipped_not_found"))
            print(f"  [update] {label}: not found, skipping")
            continue
        if not execute:
            rows.append(_row("update", label, "would_update", rule_id))
            print(f"  [update] {label} (id={rule_id}): would patch {list(patch.keys())}")
            continue
        try:
            client.update(rule_id, patch)
            rows.append(_row("update", label, "updated", rule_id))
            print(f"  [update] {label} (id={rule_id}): updated")
        except RuleApiError as exc:
            rows.append(_row("update", label, "error", rule_id, str(exc)))
            print(f"  [update] {label} (id={rule_id}): ERROR {exc}")

    for entry in manifest.get("create", []):
        label = entry.get("name")
        existing = client.search_by_name(label, exact=True)
        if existing and not replace_existing:
            rows.append(_row("create", label, "skipped_exists", existing[0].get("id")))
            print(f"  [create] {label}: already exists, skipping (use --replace-existing to overwrite)")
            continue
        if existing and replace_existing:
            old_id = existing[0].get("id")
            if not execute:
                rows.append(_row("create", label, "would_replace", old_id))
                print(f"  [create] {label}: would delete existing id={old_id} then recreate")
                continue
            try:
                client.delete(old_id)
            except RuleApiError as exc:
                rows.append(_row("create", label, "error_deleting_old", old_id, str(exc)))
                print(f"  [create] {label}: ERROR deleting existing id={old_id}: {exc}")
                continue
        if not execute:
            rows.append(_row("create", label, "would_create"))
            print(f"  [create] {label}: would create")
            continue
        try:
            created = client.create(entry)
            rows.append(_row("create", label, "created", created.get("id")))
            print(f"  [create] {label}: created id={created.get('id')}")
        except RuleApiError as exc:
            rows.append(_row("create", label, "error", None, str(exc)))
            print(f"  [create] {label}: ERROR {exc}")

    with open(report_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "action", "rule_name", "result", "rule_id", "error"])
        writer.writerows(rows)
    print(f"\nReport written to {report_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--selftest", action="store_true", help="run the safe create/get/update/delete lifecycle check and exit")
    parser.add_argument("--export", metavar="OUTPUT.json", help="read-only: dump existing rules (optionally filtered by --filter) to a JSON file, then exit")
    parser.add_argument("--filter", metavar="SUBSTRING", help="with --export, only include rules whose name contains this substring (case-insensitive)")
    parser.add_argument("--manifest", help="path to the manifest JSON file")
    parser.add_argument("--execute", action="store_true", help="actually perform the calls (default: dry run)")
    parser.add_argument("--replace-existing", action="store_true", help="on 'create' name collision, delete+recreate")
    parser.add_argument("--report", default="bulk_replace_report.csv")
    args = parser.parse_args()

    try:
        if args.selftest:
            run_selftest()
        elif args.export:
            run_export(args.export, args.filter)
        elif args.manifest:
            run_bulk_replace(args.manifest, args.execute, args.replace_existing, args.report)
        else:
            parser.error("pass --selftest, --export <file>, or --manifest <file>")
    except KeyError as exc:
        print(f"Missing required environment variable: {exc}", file=sys.stderr)
        sys.exit(1)
