#!/usr/bin/env python3
"""How many CISA KEV entries have an OSV package advisory, per ecosystem and year added.

Usage: kev_ecosystems.py KEV.json Name=all.zip [Name=all.zip ...] [--list]
Standard library only. Zip members are read in memory, nothing is extracted or executed.
A CVE counts for an ecosystem if a non-withdrawn OSV record there names it (id, aliases or upstream)
and lists an affected package of that ecosystem.
"""
import json, sys, zipfile
from collections import defaultdict


def cves_in_records(records, ecosystem):
    """-> {cve: set(package names)} for one ecosystem."""
    out = defaultdict(set)
    for r in records:
        if r.get("withdrawn"):
            continue
        pkgs = {a["package"]["name"] for a in r.get("affected", [])
                if a.get("package", {}).get("ecosystem", "").split(":")[0] == ecosystem}
        if not pkgs:
            continue
        for i in [r.get("id", "")] + r.get("aliases", []) + r.get("upstream", []):
            if i.startswith("CVE-"):
                out[i] |= pkgs
    return out


def read_zip(path):
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            # MAL- records describe malicious packages, they carry no KEV CVE and are most of npm
            if info.filename.endswith(".json") and not info.filename.startswith("MAL-") and info.file_size < 5_000_000:
                yield json.loads(z.read(info))


def summarise(kev, per_ecosystem):
    """-> rows per year added to KEV: total entries, entries in any ecosystem, per ecosystem."""
    years = defaultdict(lambda: {"kev": 0, "any": 0, **{e: 0 for e in per_ecosystem}})
    for v in kev["vulnerabilities"]:
        row = years[v["dateAdded"][:4]]
        row["kev"] += 1
        hit = [e for e, cves in per_ecosystem.items() if v["cveID"] in cves]
        row["any"] += bool(hit)
        for e in hit:
            row[e] += 1
    return dict(sorted(years.items()))


def main(argv):
    show = "--list" in argv
    argv = [a for a in argv if a != "--list"]
    if len(argv) < 2:
        print(__doc__)
        return 2
    kev = json.load(open(argv[0], encoding="utf-8"))
    per = {}
    for spec in argv[1:]:
        name, path = spec.split("=", 1)
        per[name] = cves_in_records(read_zip(path), name)
    print("KEV catalogue", kev.get("catalogVersion"), "released", kev.get("dateReleased"), "entries", len(kev["vulnerabilities"]))
    rows = summarise(kev, per)
    print("year  kev  any  " + "  ".join(per))
    for y, r in rows.items():
        print(y, f"{r['kev']:4d} {r['any']:4d}  " + "  ".join(f"{r[e]:{len(e)}d}" for e in per))
    if show:
        for v in sorted(kev["vulnerabilities"], key=lambda v: v["dateAdded"]):
            hit = {e: sorted(c[v["cveID"]])[:3] for e, c in per.items() if v["cveID"] in c}
            if hit and v["dateAdded"] >= "2025":
                print(v["dateAdded"], v["cveID"], hit)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
