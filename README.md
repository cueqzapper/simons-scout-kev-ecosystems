# kev-ecosystems

How often does an "actively exploited" vulnerability (CISA KEV catalogue) name a package in the usual
open-source package ecosystems? Useful before sizing any product around CRA Article 14 reporting.

```
curl -O https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
curl -o PyPI.zip https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip   # same for npm, Maven, ...
python3 kev_ecosystems.py known_exploited_vulnerabilities.json PyPI=PyPI.zip npm=npm.zip --list
python3 test_kev.py
```

## Measured 2026-12-02 (KEV 2026.11.30; npm, PyPI, Maven, Packagist, NuGet, Go, RubyGems, crates.io)

| year added to KEV | KEV entries | with a package advisory in one of the 8 |
|---|---|---|
| 2025 | 245 | 17 (7 %) |
| 2026, to 30 Nov | 326 | 35 (11 %) |

Full output: `result-2026-12-02.txt`; input checksums: `inputs.sha256` (the live files change daily).

## Do not read more into it than this
- Many matches are whole applications published as packages (langflow, craftcms, drupal), not libraries
  a product would typically embed.
- Not covered: C/C++ libraries shipped inside a product, operating system packages, vendored or copied
  code, firmware. A small count here does not mean a product is safe.
- KEV is not complete: exploitation can be known to a manufacturer without a KEV entry.
- It says nothing about whether a product is exploitable or in legal scope. Not legal advice.

Data: CISA KEV catalogue; OSV.dev (records keep their own licences). Code: MIT.
