"""HTTP 200 is not a finding unless the body keeps the sensitive content."""

import unittest

from atlasec.modules.exposure.baseline import SENSITIVE_PATHS, application_not_found, judge_exposed_body
from atlasec.scanners.cve_probe import match_signatures

OPENAPI = next(p for p in SENSITIVE_PATHS if p[3] == "/openapi.json")
HEAP = next(p for p in SENSITIVE_PATHS if p[3] == "/actuator/heapdump")
WRAPPER = '{"headers":{},"statusCode":"NOT_FOUND","statusCodeValue":404}'


class ExposureEvidence(unittest.TestCase):
    def test_wrapped_404_is_not_a_risk(self):
        self.assertTrue(application_not_found(WRAPPER))
        level, actual, detail = judge_exposed_body(WRAPPER, "application/json", OPENAPI[4], "/openapi.json")
        self.assertEqual(level, "pass")
        self.assertIn("默认", actual)
        self.assertIn("不记为风险", detail)

    def test_same_body_as_missing_path_is_not_a_risk(self):
        body = '{"code":404,"message":"no such api, handled"}'
        level, _, _ = judge_exposed_body(body, "application/json", OPENAPI[4], "/openapi.json", body)
        self.assertEqual(level, "pass")

    def test_real_openapi_document_is_a_risk(self):
        body = '{"openapi":"3.0.1","paths":{"/pay":{"get":{"description":"' + ("x" * 220) + '"}}}}'
        self.assertGreater(len(body.encode()), 200)
        level, _, detail = judge_exposed_body(body, "application/json", OPENAPI[4], "/openapi.json", WRAPPER)
        self.assertEqual(level, "fail")
        self.assertIn("已渗透", detail)

    def test_short_json_sentence_is_not_a_risk(self):
        body = '{"code":0,"message":"success","data":null}'
        self.assertLessEqual(len(body.encode()), 200)
        level, actual, detail = judge_exposed_body(body, "application/json", OPENAPI[4], "/openapi.json", "")
        self.assertEqual(level, "pass")
        self.assertIn("默认 JSON", actual)
        self.assertIn("不记为风险", detail)

    def test_bare_200_without_payload_is_not_high(self):
        level, _, detail = judge_exposed_body('{"ok":true}', "application/json", OPENAPI[4], "/openapi.json")
        self.assertEqual(level, "pass")
        self.assertIn("不记为风险", detail)

    def test_echoed_vite_path_in_app_json_is_not_a_risk(self):
        vite = next(p for p in SENSITIVE_PATHS if p[3] == "/@vite/client")
        control = '{"code":0,"message":"ok","path":"/_atlas_baseline_404_probe_check"}'
        body = '{"code":0,"message":"ok","path":"/@vite/client"}'
        level, _, detail = judge_exposed_body(body, "application/json", vite[4], "/@vite/client", control)
        self.assertEqual(level, "pass")
        self.assertTrue("不记为风险" in detail or "没有渗透" in detail or "没有拿到目标文件" in detail)

    def test_real_vite_client_source_is_a_risk(self):
        vite = next(p for p in SENSITIVE_PATHS if p[3] == "/@vite/client")
        body = "import.meta.hot.accept();\nexport function createHotContext(){}"
        level, _, _ = judge_exposed_body(body, "application/javascript", vite[4], "/@vite/client", '{"code":0}')
        self.assertEqual(level, "fail")

    def test_package_json_name_only_is_not_a_risk(self):
        pkg = next(p for p in SENSITIVE_PATHS if p[3] == "/package.json")
        level, _, _ = judge_exposed_body(
            '{"name":"gateway","code":0}', "application/json", pkg[4], "/package.json", '{"code":404}'
        )
        self.assertEqual(level, "pass")
        hit, _, _ = judge_exposed_body(
            '{"name":"app","dependencies":{"vue":"3.4.0","pad":"' + ("x" * 220) + '"}}',
            "application/json",
            pkg[4],
            "/package.json",
            '{"code":404}',
        )
        self.assertEqual(hit, "fail")

    def test_heapdump_needs_the_dump_itself(self):
        miss, _, _ = judge_exposed_body(WRAPPER, "application/octet-stream", HEAP[4], "/actuator/heapdump")
        self.assertEqual(miss, "pass")
        hit, _, _ = judge_exposed_body("JAVA PROFILE 1.0.2\x00heap", "application/octet-stream", HEAP[4], "/actuator/heapdump")
        self.assertEqual(hit, "fail")

    def test_status_only_match_on_wrapped_404_is_dropped(self):
        response = {"status": 200, "headers": {}, "body": WRAPPER.encode()}
        signatures = [{"id": "status", "match": {"status_in": [200]}, "state": "observed", "evidence": "200"}]
        self.assertEqual(match_signatures(signatures, response, "atlasec-x"), [])

    def test_body_evidence_still_counts(self):
        response = {"status": 200, "headers": {}, "body": b"JAVA PROFILE heap dump"}
        signatures = [
            {
                "id": "dump",
                "match": {"status_in": [200], "body_contains": "JAVA PROFILE"},
                "state": "observed",
                "evidence": "heap",
            }
        ]
        self.assertEqual(match_signatures(signatures, response, "atlasec-x")[0]["signature_id"], "dump")


if __name__ == "__main__":
    unittest.main()
