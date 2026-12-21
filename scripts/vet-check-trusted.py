#!/usr/bin/env python3
"""Passes cargo vet failures that a trusted publisher in supply-chain/audits.toml covers.

`cargo vet --locked` reads who published each version from supply-chain/imports.lock and never
asks crates.io, so a release newer than that file fails even when its publisher is trusted: every
Dependabot update does. Running cargo vet unlocked would ask crates.io about every trusted crate
(hundreds of requests from a fresh runner, which crates.io rate-limits), so CI runs it locked and,
when it fails, gives this script its JSON report. For each failing version the script asks
crates.io who published it and when, and passes only if a [[trusted.<crate>]] entry matches as
cargo vet would match it: same user or Trusted Publishing workflow, start <= date < end, and
criteria that cover what is missing. Anything else, such as a crate new to the tree, a release by
someone else, or a violation, still fails.

Usage: cargo vet --locked --output-format=json > vet.json || scripts/vet-check-trusted.py vet.json
"""
import json
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

AUDITS = Path(__file__).resolve().parent.parent / "supply-chain" / "audits.toml"
# safe-to-deploy implies safe-to-run, cargo vet's two built-in criteria.
IMPLIED = {"safe-to-deploy": {"safe-to-deploy", "safe-to-run"}, "safe-to-run": {"safe-to-run"}}


def published(name, version):
    """Returns (source, date) for one crates.io release, as cargo vet records them."""
    url = f"https://crates.io/api/v1/crates/{name}/{version}"
    request = urllib.request.Request(url, headers={"User-Agent": "kemlock-server-ci (cargo vet trusted check)"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                release = json.load(response)["version"]
            break
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None, None
            if error.code != 429 or attempt == 3:
                raise
            time.sleep(10 * (attempt + 1))
    date = release["created_at"][:10]
    workflow = release.get("trustpub_data") or {}
    if workflow.get("provider") == "github":
        return ("trusted-publisher", f"github:{workflow['repository']}"), date
    user = release.get("published_by") or {}
    if user.get("id") is not None:
        return ("user-id", user["id"]), date
    return None, date


def covers(entry, missing):
    criteria = entry["criteria"]
    criteria = [criteria] if isinstance(criteria, str) else criteria
    granted = set().union(*(IMPLIED.get(c, {c}) for c in criteria))
    return set(missing) <= granted


def main():
    report = json.loads(Path(sys.argv[1]).read_text())
    conclusion = report.get("conclusion")
    if conclusion == "success":
        return 0
    if conclusion != "fail (vetting)":
        print(f"::error title=cargo vet::{conclusion}; run cargo vet locally")
        return 1

    trusted = tomllib.loads(AUDITS.read_text()).get("trusted", {})
    left = []
    for failure in report["failures"]:
        name, version, missing = failure["name"], failure["version"], failure["missing_criteria"]
        source, date = published(name, version)
        match = next(
            (
                entry
                for entry in trusted.get(name, [])
                if source is not None
                and entry.get(source[0]) == source[1]
                and str(entry["start"]) <= date < str(entry["end"])
                and covers(entry, missing)
            ),
            None,
        )
        who = f"{source[0]} {source[1]}" if source else "no recorded publisher"
        if date is None:
            print(f"::error title=cargo vet::{name} {version} is not on crates.io: missing {', '.join(missing)}")
            left.append(name)
            continue
        if match:
            print(f"{name} {version}: published {date} by {who}, which audits.toml trusts")
        else:
            print(f"::error title=cargo vet::{name} {version} (published {date} by {who}) is not trusted: "
                  f"missing {', '.join(missing)}")
            left.append(name)
        time.sleep(1)

    if left:
        print("Audit them, or add an exemption or a trust entry: see CONTRIBUTING.md.")
        return 1
    print("Every failure is a release by a trusted publisher; run cargo vet to record them in imports.lock.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
