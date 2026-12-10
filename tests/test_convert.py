"""Golden tests for the Shadowrocket -> Quantumult X converter.

Run: python3 -m unittest discover -s tests -v
These tests pin the conversion mapping: if a mapping changes, a test
fails before the workflow can publish a wrong ruleset.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from convert import convert_file, convert_rule_line, convert_ruleset_lines
from sync import count_rules, is_bad_drop


class TestMapping(unittest.TestCase):
    def test_basic_types(self):
        cases = {
            "DOMAIN-SUFFIX,example.com,PROXY": "host-suffix, example.com, proxy",
            "DOMAIN,example.com,DIRECT": "host, example.com, direct",
            "DOMAIN-KEYWORD,ads,REJECT": "host-keyword, ads, reject",
            "DOMAIN-WILDCARD,*.example.com,PROXY": "host-wildcard, *.example.com, proxy",
            "IP-CIDR,1.2.3.0/24,PROXY,no-resolve": "ip-cidr, 1.2.3.0/24, proxy, no-resolve",
            "IP-CIDR,2001:db8::/32,PROXY": "ip6-cidr, 2001:db8::/32, proxy",
            "GEOIP,CN,DIRECT": "geoip, cn, direct",
            "GEOIP,CN,DIRECT,no-resolve": "geoip, cn, direct, no-resolve",
            "FINAL,DIRECT": "final, direct",
            "FINAL": "final, direct",
        }
        for src, want in cases.items():
            self.assertEqual(convert_rule_line(src), want, src)

    def test_user_agent_with_commas(self):
        line = "USER-AGENT,Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X),PROXY"
        self.assertEqual(
            convert_rule_line(line),
            "user-agent, Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X), proxy",
        )

    def test_unsupported_becomes_comment(self):
        out = convert_rule_line("PROCESS-NAME,com.example.app,REJECT")
        self.assertTrue(out.startswith("# [skipped"))

    def test_ruleset_lines_skip_count(self):
        lines = [
            "host-suffix, example.com, proxy",
            "URL-REGEX,^https?://example.com/.+,REJECT",
            "IP-ASN,56040,DIRECT",
            "# a comment",
            "",
        ]
        out, n_skipped = convert_ruleset_lines(lines, "proxy")
        self.assertEqual(n_skipped, 2)
        self.assertIn("host-suffix, example.com, proxy", out)
        self.assertIn("# [skipped, QX unsupported] URL-REGEX,^https?://example.com/.+,REJECT", out)


class TestConvertFile(unittest.TestCase):
    SRC = """[Rule]
DOMAIN-SUFFIX,example.com,PROXY
DOMAIN-SUFFIX,EXAMPLE.COM,PROXY
DOMAIN-SUFFIX,dup.com,DIRECT
DOMAIN-SUFFIX,dup.com,DIRECT
USER-AGENT,Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X),PROXY
GEOIP,CN,DIRECT,no-resolve
FINAL,DIRECT
[URL Rewrite]
^https?://(www.)?google.cn https://www.google.com 302
[MITM]
hostname = %APPEND%,*.example.com, *.test.com
"""

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "t.conf"
            src.write_text(self.SRC, encoding="utf-8")
            out_list, out_conf = Path(d) / "t.list", Path(d) / "t.conf.out"
            n, sk, dd = convert_file(src, out_list, out_conf, "https://example.com/t.conf", "UTC 2026-12-10 00:00:00")
            self.assertEqual((n, sk, dd), (5, 0, 2))
            rules = [l for l in out_list.read_text().splitlines() if l and not l.startswith("#")]
            self.assertEqual(rules[-1], "final, direct")
            self.assertIn("user-agent, Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X), proxy", rules)
            self.assertIn("geoip, cn, direct, no-resolve", rules)
            self.assertEqual(rules.count("host-suffix, example.com, proxy"), 1)
            conf = out_conf.read_text()
            self.assertIn("hostname = *.example.com,*.test.com", conf)
            self.assertNotIn("%APPEND%", conf)
            self.assertNotIn("[policy]", conf)
            self.assertIn("^https?://(www.)?google.cn url 302 https://www.google.com", conf)


class TestSyncHelpers(unittest.TestCase):
    def test_count_rules(self):
        self.assertEqual(count_rules("# comment\n\nhost-suffix, a.com, proxy\nfinal, direct\n"), 2)

    def test_is_bad_drop(self):
        self.assertTrue(is_bad_drop(1000, 400))
        self.assertFalse(is_bad_drop(1000, 500))
        self.assertFalse(is_bad_drop(1000, 900))
        self.assertFalse(is_bad_drop(0, 0))


if __name__ == "__main__":
    unittest.main()
