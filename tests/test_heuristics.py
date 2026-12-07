import unittest

from heuristics import analyze_url, assess_url_risk


class AnalyzeUrlTests(unittest.TestCase):
    def test_clear_url_reports_each_check_and_low_heuristic_score(self):
        result = analyze_url("https://example.com/")

        self.assertEqual(len(result["evidence"]), 4)
        self.assertEqual(result["threat_status"], "not_queried")
        self.assertEqual(
            {item["category"] for item in result["evidence"]},
            {
                "lookalike_domain",
                "url_structure",
                "suspicious_keywords",
                "threat_intelligence",
            },
        )
        self.assertTrue(
            all(item["state"] != "flagged" for item in result["evidence"])
        )
        self.assertEqual(result["risk_assessment"]["risk_score"], 0)
        self.assertEqual(
            result["risk_assessment"]["recommended_verdict"], "SAFE"
        )

    def test_checks_url_structure_and_keywords_without_ip_detection(self):
        result = analyze_url("http://example.com/login/account")
        states = {item["category"]: item["state"] for item in result["evidence"]}

        self.assertNotIn("ip_address", states)
        self.assertEqual(states["url_structure"], "flagged")
        self.assertEqual(states["suspicious_keywords"], "flagged")

    def test_risk_score_shows_weighted_basis_and_possible_false_positives(self):
        result = analyze_url(
            "http://paypa1-login.example/login",
            threat_lookup=lambda _hostname: {
                "status": "listed",
                "summary": "Test listing.",
            },
            threat_lookup_requested=True,
        )
        assessment = result["risk_assessment"]
        self.assertEqual(assessment["risk_score"], 100)
        self.assertEqual(assessment["recommended_verdict"], "SUSPICIOUS")

        adjusted = assess_url_risk(
            result["evidence"], ["lookalike_domain", "threat_intelligence"]
        )
        self.assertEqual(adjusted["risk_score"], 30)
        self.assertEqual(adjusted["recommended_verdict"], "SUSPICIOUS")
        self.assertEqual(len(assessment["basis"]), 4)

    def test_ip_literal_remains_a_url_without_an_ip_specific_signal(self):
        result = analyze_url("http://127.0.0.1/login")
        categories = {item["category"] for item in result["evidence"]}

        self.assertNotIn("ip_address", categories)
        self.assertEqual(len(categories), 4)

    def test_detects_close_brand_match_and_keywords(self):
        result = analyze_url("https://paypa1-login.com/verify/account")
        details = {item["category"]: item for item in result["evidence"]}

        self.assertTrue(result["has_typosquatting"])
        self.assertEqual(details["lookalike_domain"]["state"], "flagged")
        self.assertIn("paypal", details["lookalike_domain"]["detail"])
        self.assertIn("account", details["suspicious_keywords"]["detail"])

    def test_threat_lookup_receives_hostname_only_when_requested(self):
        received_hosts = []

        def fake_lookup(hostname):
            received_hosts.append(hostname)
            return {"status": "listed", "summary": "Test listing."}

        result = analyze_url(
            "https://example.com/private/path?token=hidden",
            threat_lookup=fake_lookup,
            threat_lookup_requested=True,
        )

        self.assertEqual(received_hosts, ["example.com"])
        self.assertEqual(result["threat_status"], "listed")
        self.assertEqual(result["evidence"][-1]["state"], "flagged")
        self.assertNotIn("private", result["evidence"][-1]["detail"])

    def test_rejects_non_http_urls(self):
        for invalid_url in ("", "ftp://example.com", "https:///missing-host"):
            with self.subTest(url=invalid_url):
                with self.assertRaises(ValueError):
                    analyze_url(invalid_url)


if __name__ == "__main__":
    unittest.main()
