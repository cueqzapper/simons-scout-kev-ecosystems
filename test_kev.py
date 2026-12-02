import io, json, os, tempfile, unittest, zipfile
import kev_ecosystems as k


def rec(i, eco, pkg, **extra):
    return {"id": i, "affected": [{"package": {"ecosystem": eco, "name": pkg}}], **extra}


class T(unittest.TestCase):
    def test_alias_upstream_withdrawn_and_other_ecosystem(self):
        got = k.cves_in_records([
            rec("GHSA-a", "PyPI", "x", aliases=["CVE-1"]),
            rec("CVE-2", "PyPI", "y"),
            rec("X-1", "PyPI", "z", upstream=["CVE-3"]),
            rec("GHSA-b", "PyPI", "w", aliases=["CVE-4"], withdrawn="2026-01-01"),
            rec("GHSA-c", "npm", "v", aliases=["CVE-5"]),
        ], "PyPI")
        self.assertEqual(sorted(got), ["CVE-1", "CVE-2", "CVE-3"])

    def test_counts_each_cve_once_in_any(self):
        kev = {"vulnerabilities": [{"cveID": "CVE-1", "dateAdded": "2026-01-02"},
                                   {"cveID": "CVE-9", "dateAdded": "2026-03-02"}]}
        rows = k.summarise(kev, {"PyPI": {"CVE-1": {"x"}}, "npm": {"CVE-1": {"y"}}})
        self.assertEqual(rows["2026"], {"kev": 2, "any": 1, "PyPI": 1, "npm": 1})

    def test_zip_skips_malware_records(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.zip")
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("MAL-1.json", "{}")
                z.writestr("GHSA-a.json", json.dumps({"id": "GHSA-a"}))
            self.assertEqual([r["id"] for r in k.read_zip(p)], ["GHSA-a"])


if __name__ == "__main__":
    unittest.main()
