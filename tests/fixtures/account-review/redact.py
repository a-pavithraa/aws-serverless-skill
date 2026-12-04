#!/usr/bin/env python3
"""Make a sandbox snapshot safe to commit: fake account ID, only fixture buckets, CloudTrail reduced to
who created what (no IPs, access keys or user agents), no spend figures.

Usage: python redact.py SNAPSHOT OUT
"""

import json
import re
import sys
from pathlib import Path

FAKE_ACCOUNT = "111122223333"


def redact(data):
    account = data["account"]
    calls = []
    for call in data["calls"]:
        if call["service"] == "s3" and call["params"].get("Bucket", "arv-").split("-")[0] != "arv":
            continue
        for page in call["pages"]:
            if call["operation"] == "list_buckets":
                page["Buckets"] = [b for b in page.get("Buckets", []) if b["Name"].startswith("arv-")]
                page.pop("Owner", None)
            for event in page.get("Events", []):
                full = json.loads(event.get("CloudTrailEvent", "{}"))
                event["CloudTrailEvent"] = json.dumps({"requestParameters": full.get("requestParameters")}, sort_keys=True)
                event.pop("AccessKeyId", None)
            for period in page.get("ResultsByTime", []):  # the sandbox account's own spend
                period["Groups"] = []
            if call["operation"] == "lookup_events":
                page["Events"] = [e for e in page.get("Events", []) if "arv-" in json.dumps(e)]
        calls.append(call)
    data = {**data, "calls": calls, "caller": f"arn:aws:sts::{account}:assumed-role/sandbox/review"}
    text = json.dumps(data, indent=1, sort_keys=True)
    text = re.sub(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "192.0.2.1", text)
    text = re.sub(r'"Username": "(?!arv-|ECS_)[^"]+"', '"Username": "sandbox-admin"', text)
    text = re.sub(r":user/[A-Za-z0-9+=,.@_-]+", ":user/sandbox-admin", text)
    return text.replace(account, FAKE_ACCOUNT)


if __name__ == "__main__":
    source = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    Path(sys.argv[2]).write_text(redact(source) + "\n", encoding="utf-8", newline="\n")
