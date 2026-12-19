#!/usr/bin/env python3
"""
Export Cortex Cloud rules (OOTB or custom) to CSV, including full XQL query text.

Uses POST /public_api/v1/rule/search (paginated, max window 1000 per request).
This endpoint is a plain REST call and does not consume XQL query quota.

Setup:
    export CORTEX_FQDN="your-tenant.xdr.xx.paloaltonetworks.com"   # no "api-" prefix
    export CORTEX_API_KEY_ID="123"
    export CORTEX_API_KEY="xxxxxxxx"
    export CORTEX_AUTH_MODE="standard"      # or "advanced", depending on your key type

Usage:
    python cortex_export_rules.py                          # OOTB rules -> cortex_ootb_rules_export.csv
    python cortex_export_rules.py --custom-only             # custom rules instead
    python cortex_export_rules.py --output my_export.csv
"""
import argparse
import csv
import datetime
import hashlib
import json
import os
import secrets
import string
import time
import urllib.error
import urllib.request

PAGE_SIZE = 1000  # API-enforced max window per request

FIELDS = [
    "id", "name", "description", "type", "rule_class", "severity",
    "providers", "asset_types", "labels", "compliance_metadata",
    "enabled", "created_by", "created_on", "last_modified_by", "last_modified_on",
    "query_xql",
]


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

    def headers(self):
        if self.auth_mode == "standard":
            return {
                "x-xdr-auth-id": self.key_id,
                "Authorization": self.api_key,
                "Content-Type": "application/json",
            }
        nonce = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(64))
        timestamp = str(int(time.time()) * 1000)
        auth_hash = hashlib.sha256(f"{self.api_key}{nonce}{timestamp}".encode("utf-8")).hexdigest()
        return {
            "x-xdr-auth-id": self.key_id,
            "x-xdr-nonce": nonce,
            "x-xdr-timestamp": timestamp,
            "Authorization": auth_hash,
            "Content-Type": "application/json",
        }


def fetch_page(config, search_from, search_to):
    payload = json.dumps({"search_from": search_from, "search_to": search_to}).encode()
    req = urllib.request.Request(
        f"{config.base_url}/public_api/v1/rule/search",
        data=payload,
        headers=config.headers(),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read())


def fetch_all_rules(config):
    """Page through every rule visible to this API key."""
    rules = []
    search_from = 0
    while True:
        result = fetch_page(config, search_from, search_from + PAGE_SIZE)
        data = result.get("data", [])
        rules.extend(data)
        total = result.get("metadata", {}).get("total_count", 0)
        print(f"  fetched {len(rules)}/{total} rules...")
        search_from += PAGE_SIZE
        if search_from >= total or not data:
            break
    return rules


def join_list(values):
    return "; ".join(str(v) for v in values) if values else ""


def fmt_time(ts):
    if not ts:
        return ""
    return datetime.datetime.fromtimestamp(ts / 1000, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def compliance_join(entries):
    if not entries:
        return ""
    return "; ".join(f"{c.get('standard_name', '')}:{c.get('control_name', '')}" for c in entries)


def rule_to_row(rule):
    return {
        "id": rule.get("id", ""),
        "name": rule.get("name", ""),
        "description": rule.get("description", ""),
        "type": rule.get("type", ""),
        "rule_class": rule.get("rule_class", ""),
        "severity": rule.get("severity", ""),
        "providers": join_list(rule.get("providers")),
        "asset_types": join_list(rule.get("asset_types")),
        "labels": join_list(rule.get("labels")),
        "compliance_metadata": compliance_join(rule.get("compliance_metadata")),
        "enabled": rule.get("enabled", ""),
        "created_by": rule.get("created_by", ""),
        "created_on": fmt_time(rule.get("created_on")),
        "last_modified_by": rule.get("last_modified_by", ""),
        "last_modified_on": fmt_time(rule.get("last_modified_on")),
        "query_xql": (rule.get("query") or {}).get("xql", ""),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", default="cortex_ootb_rules_export.csv", help="Output CSV path")
    parser.add_argument("--custom-only", action="store_true", help="Export custom rules instead of OOTB rules")
    args = parser.parse_args()

    config = CortexConfig()
    print(f"Tenant: {config.base_url}  auth_mode={config.auth_mode}")

    print("Fetching full rule catalog...")
    all_rules = fetch_all_rules(config)

    want_system_default = not args.custom_only
    selected = [r for r in all_rules if r.get("system_default") == want_system_default]
    selected.sort(key=lambda r: (r.get("name") or "").lower())

    label = "custom" if args.custom_only else "OOTB"
    print(f"{len(selected)} {label} rules out of {len(all_rules)} total.")

    with open(args.output, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        for rule in selected:
            writer.writerow(rule_to_row(rule))

    print(f"Wrote {len(selected)} rules to {args.output}")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code}: {e.read().decode(errors='replace')}")
        raise SystemExit(1)
