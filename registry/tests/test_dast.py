import json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fz_dast
from helpers import TempRepo

FX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "dast")
CANARY = "PLANTED-EVIDENCE-CANARY-7f3a"
STORED = "~/proj/keyorix-private/dast/2026-12-19/report.json"


def fx(name):
    return os.path.join(FX, name)


def load(name):
    with open(fx(name)) as f:
        return json.load(f)


class Normalise(unittest.TestCase):
    def test_ids_collapse_and_query_is_dropped(self):
        p = fz_dast.norm_path("https://h.test/api/v1/a/3f2b8c1e-0a4d-4e7b-9c11-2d5e6f708192/b/42/?q=1#frag")
        self.assertEqual(p, "/api/v1/a/{uuid}/b/{n}")

    def test_payload_in_path_is_collapsed(self):
        self.assertEqual(fz_dast.norm_path("https://h.test/a/%3Cscript%3E/b"), "/a/{x}/b")
        self.assertEqual(fz_dast.norm_path(""), "/")


class Nuclei(unittest.TestCase):
    def test_empty_successful_is_clean(self):
        r = fz_dast.parse_nuclei_sarif(load("nuclei-empty-ok.sarif"))
        self.assertEqual((r["status"], r["rows"]), ("clean", []))

    def test_empty_failed_is_run_failed_never_clean(self):
        r = fz_dast.parse_nuclei_sarif(load("nuclei-empty-failed.sarif"))
        self.assertEqual(r["status"], "run-failed")
        self.assertIn("executionSuccessful", r["reason"])

    def test_empty_without_invocation_info_is_run_failed(self):
        for doc in ({"runs": []}, {"runs": [{"results": []}]},
                    {"runs": [{"invocations": [{}], "results": []}]},
                    {"runs": [{"invocations": [{"executionSuccessful": "true"}], "results": []}]}):
            self.assertEqual(fz_dast.parse_nuclei_sarif(doc)["status"], "run-failed", doc)

    def test_not_sarif_is_an_error(self):
        with self.assertRaises(fz_dast.DastError):
            fz_dast.parse_nuclei_sarif({"site": []})

    def test_results_with_failed_invocation_are_findings_marked_incomplete(self):
        doc = load("nuclei-one-result.sarif")
        doc["runs"][0]["invocations"][0]["executionSuccessful"] = False
        r = fz_dast.parse_nuclei_sarif(doc)
        self.assertEqual((r["status"], r["incomplete"]), ("findings", True))

    def test_one_result_and_uuid_duplicates_collapse(self):
        r = fz_dast.parse_nuclei_sarif(load("nuclei-one-result.sarif"))
        self.assertEqual(r["status"], "findings")
        by = {x["rule"]: x for x in r["rows"]}
        self.assertEqual(len(r["rows"]), 2)
        panel = by["synthetic-exposed-panel"]
        self.assertEqual((panel["path"], panel["count"], panel["severity"], panel["cwe"]),
                         ("/api/v1/widgets/{uuid}/panel", 2, "high", [200]))
        self.assertEqual(by["synthetic-missing-header"]["severity"], "low")
        self.assertEqual(by["synthetic-missing-header"]["path"], "/")

    def test_severity_is_the_rules_own_and_unrated_when_absent(self):
        doc = {"runs": [{"invocations": [{"executionSuccessful": True}], "results": [
            {"ruleId": "r1", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/a"}}}]},
            {"ruleId": "r2", "properties": {"security-severity": "9.8"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/b"}}}]}]}]}
        sev = {x["rule"]: x["severity"] for x in fz_dast.parse_nuclei_sarif(doc)["rows"]}
        self.assertEqual(sev, {"r1": "unrated", "r2": "critical"})


class Zap(unittest.TestCase):
    def test_alert_with_three_instances_makes_rows_per_method_and_path(self):
        r = fz_dast.parse_zap_json(load("zap-alerts.json"))
        rows = [x for x in r["rows"] if x["rule"] == "90001"]
        self.assertEqual([(x["method"], x["path"], x["count"], x["severity"], x["cwe"]) for x in rows],
                         [("GET", "/api/v1/items/{n}", 2, "high", [89]),
                          ("POST", "/api/v1/items/{n}", 1, "high", [89])])

    def test_no_site_is_run_failed(self):
        self.assertEqual(fz_dast.parse_zap_json(load("zap-no-site.json"))["status"], "run-failed")

    def test_site_without_alerts_is_clean(self):
        self.assertEqual(fz_dast.parse_zap_json({"site": [{"@name": "x", "alerts": []}]})["status"], "clean")

    def test_evidence_is_not_in_the_parsed_rows(self):
        self.assertNotIn(CANARY, json.dumps(fz_dast.parse_zap_json(load("zap-alerts.json"))))
        self.assertNotIn(CANARY, json.dumps(fz_dast.parse_nuclei_sarif(load("nuclei-one-result.sarif"))))


class Exceptions(unittest.TestCase):
    def test_yaml_subset(self):
        ex = fz_dast.load_exceptions(fx("accepted-exceptions.yaml"))
        self.assertEqual(ex, [{"id": "100001"}, {"id": "synthetic-missing-header"},
                              {"id": "synthetic-exposed-panel", "path": "/api/v1/legacy/*"}])

    def test_json_export(self):
        p = os.path.join(os.environ.get("TMPDIR", "/tmp"), "dast-ex-%d.json" % os.getpid())
        with open(p, "w") as f:
            json.dump({"exceptions": [{"plugin": 100001}, "r2"]}, f)
        try:
            self.assertEqual(fz_dast.load_exceptions(p), [{"id": "100001"}, {"id": "r2"}])
        finally:
            os.remove(p)

    def test_unsupported_yaml_fails_closed(self):
        for bad in ("- id: x\n  paths:\n    - /a\n", "- {id: x}\n", "- id: x\n  paths:\n"):
            with self.assertRaises(fz_dast.DastError, msg=bad):
                fz_dast.parse_exceptions_yaml(bad)

    def test_path_and_rule_matching(self):
        row = {"rule": "r", "method": "GET", "path": "/api/v1/legacy/x"}
        self.assertTrue(fz_dast.is_accepted(row, [{"id": "r", "path": "/api/v1/legacy/*"}]))
        self.assertFalse(fz_dast.is_accepted(row, [{"id": "r", "path": "/api/v2/*"}]))
        self.assertFalse(fz_dast.is_accepted(row, [{"id": "other"}]))


class Cli(unittest.TestCase):
    def setUp(self):
        self.tr = TempRepo()

    def tearDown(self):
        self.tr.cleanup()

    def intake(self, report, *extra):
        return self.tr.fz("intake", "--dast", fx(report), "--report-path", STORED, *extra)

    def all_text(self):
        out = ""
        for root, _, files in os.walk(self.tr.root):
            for n in files:
                with open(os.path.join(root, n), errors="replace") as f:
                    out += f.read()
        return out

    def test_dry_run_writes_nothing(self):
        rc, out = self.intake("nuclei-one-result.sarif")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("\nnew "), 2, out)
        self.assertIn("dry run", out)
        self.assertEqual(self.tr.records(), {})

    def test_apply_creates_dast_records_and_is_idempotent(self):
        rc, out = self.intake("nuclei-one-result.sarif", "--apply")
        self.assertEqual(rc, 0, out)
        recs = self.tr.records()
        self.assertEqual(len(recs), 2)
        r = next(x for x in recs.values() if x["dast"]["rule"] == "synthetic-exposed-panel")
        self.assertEqual((r["source"], r["scope"], r["severity"], r["disposition"]), ("dast", "first-party", "high", "active"))
        self.assertEqual(r["repro"]["private_path"], STORED)
        self.assertEqual(len(r["repro"]["report_sha256"]), 64)
        self.assertEqual(r["cwe"], "CWE-200")
        self.assertEqual(r["dast"]["instances"], 2)
        before = self.all_text()
        rc2, out2 = self.intake("nuclei-one-result.sarif", "--apply")
        self.assertEqual(rc2, 0, out2)
        self.assertEqual(out2.count("known-record"), 3, out2)   # 2 rows + the summary line
        self.assertNotIn("\nnew ", out2)
        self.assertEqual(len(self.tr.records()), 2)
        self.assertEqual(self.all_text(), before)

    def test_registry_check_passes_after_apply(self):
        self.intake("zap-alerts.json", "--apply")
        rc, out = self.tr.fz("check")
        self.assertEqual(rc, 0, out)

    def test_planted_evidence_never_reaches_records_index_or_output(self):
        outs = []
        for rep in ("zap-alerts.json", "nuclei-one-result.sarif"):
            outs.append(self.intake(rep)[1])
            outs.append(self.intake(rep, "--apply")[1])
        self.assertTrue(self.tr.records())
        for o in outs:
            self.assertNotIn(CANARY, o)
        self.assertNotIn(CANARY, self.all_text())

    def test_run_failed_exits_3_and_writes_nothing(self):
        for rep in ("nuclei-empty-failed.sarif", "zap-no-site.json"):
            rc, out = self.intake(rep, "--apply")
            self.assertEqual(rc, 3, out)
            self.assertIn("run-failed", out)
            self.assertNotIn("clean", out.replace("not a clean scan", ""))
        self.assertEqual(self.tr.records(), {})

    def test_empty_successful_is_clean_exit_0(self):
        rc, out = self.intake("nuclei-empty-ok.sarif")
        self.assertEqual(rc, 0, out)
        self.assertIn("clean", out)
        self.assertNotIn("run-failed", out)

    def test_accepted_rows_are_dropped_and_not_filed(self):
        rc, out = self.intake("zap-alerts.json", "--exceptions", fx("accepted-exceptions.yaml"), "--apply")
        self.assertEqual(rc, 0, out)
        self.assertIn("accepted      100001", out)
        self.assertEqual({r["dast"]["rule"] for r in self.tr.records().values()}, {"90001"})

    def test_bad_exceptions_file_is_exit_2(self):
        p = os.path.join(self.tr.root, "ex.yaml")
        with open(p, "w") as f:
            f.write("- id: x\n  paths:\n    - /a\n")
        rc, out = self.intake("zap-alerts.json", "--exceptions", p)
        self.assertEqual(rc, 2, out)

    def test_apply_refuses_a_report_path_outside_the_private_locations(self):
        rc, out = self.tr.fz("intake", "--dast", fx("zap-alerts.json"), "--report-path", "/var/tmp/x.json", "--apply")
        self.assertEqual(rc, 2, out)
        self.assertEqual(self.tr.records(), {})

    def test_fuzz_record_with_same_route_and_cwe_is_a_possible_duplicate_not_merged(self):
        fuzz = {"id": "KFZ-2026-001", "title": "t", "module": "keyorix", "scope": "first-party", "class": "panic-nil",
                "severity": "unrated", "disposition": "active", "dates": {"found": "2026-12-01"}, "source": "fuzz",
                "repro": {"private_path": "crashers/keyorix/x"}, "endpoint": "GET /api/v1/items/{id}",
                "cwe": "CWE-89: SQL injection"}
        unrelated = dict(fuzz, id="KFZ-2026-002", endpoint="/api/v1/other", cwe="CWE-89")
        self.tr.add_record(fuzz)
        self.tr.add_record(unrelated)
        rc, out = self.intake("zap-alerts.json", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertIn("possible-duplicate KFZ-2026-001", out)
        self.assertNotIn("KFZ-2026-002 [", out)
        recs = self.tr.records()
        self.assertEqual(recs["KFZ-2026-001"], fuzz)
        self.assertEqual(len(recs), 2 + 3)
        self.assertTrue(all(r["source"] == "dast" for k, r in recs.items() if k not in ("KFZ-2026-001", "KFZ-2026-002")))

    def test_scope_is_rejected_with_dast(self):
        rc, out = self.tr.fz("intake", "--dast", fx("zap-alerts.json"), "--scope", "upstream")
        self.assertEqual(rc, 2, out)


class Heartbeat(unittest.TestCase):
    NOW = "2026-12-19T12:00:00Z"

    def test_parse_skips_malformed_lines(self):
        with open(fx("heartbeat-sample.txt")) as f:
            runs, bad = fz_dast.parse_heartbeat(f.read())
        self.assertEqual((len(runs), bad), (5, [6]))

    def test_gap_per_scan(self):
        with open(fx("heartbeat-sample.txt")) as f:
            runs, _ = fz_dast.parse_heartbeat(f.read())
        now = fz_dast.parse_ts(self.NOW)
        s = {x["scan"]: x for x in fz_dast.summarise(runs, now, 96.0, {})}
        self.assertAlmostEqual(s["nuclei"]["gap"], 16 * 24 + 7 + 50 / 60, places=1)   # 2026-12-03T04:10 -> 12-19T12:00
        self.assertEqual((s["nuclei"]["alert"], s["nuclei"]["failed_since_ok"]), (True, 2))
        self.assertEqual((s["zap-api"]["alert"], s["zap-api"]["failed_since_ok"]), (False, 1))

    def test_cli_exit_and_output(self):
        tr = TempRepo()
        try:
            rc, out = tr.fz("dast-health", "--heartbeat", fx("heartbeat-sample.txt"), "--now", self.NOW)
            self.assertEqual(rc, 1, out)
            self.assertIn("ALERT scan=nuclei last-ok=2026-12-03T04:10:00Z", out)
            self.assertIn("ok    scan=zap-api last-ok=2026-12-17T05:30:00Z", out)
            rc, out = tr.fz("dast-health", "--heartbeat", fx("heartbeat-sample.txt"), "--now", self.NOW,
                            "--limit", "nuclei=500")
            self.assertEqual(rc, 0, out)
            rc, out = tr.fz("dast-health", "--heartbeat", fx("nope.log"))
            self.assertEqual(rc, 2, out)
        finally:
            tr.cleanup()

    def test_scan_that_never_succeeded_alerts(self):
        runs, _ = fz_dast.parse_heartbeat("2026-12-18T04:00:00Z scan=x start=a end=2026-12-18T04:00:05Z exit=1 sha=s\n")
        s = fz_dast.summarise(runs, fz_dast.parse_ts(self.NOW), 96.0, {})[0]
        self.assertEqual((s["alert"], s["gap"]), (True, None))


if __name__ == "__main__":
    unittest.main()
