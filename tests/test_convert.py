"""Golden tests for the Shadowrocket -> Quantumult X converter.

Run: python3 -m unittest discover -s tests -v
These tests pin the conversion mapping: if a mapping changes, a test
fails before the workflow can publish a wrong ruleset.
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import convert
import sync
from convert import (convert_file, convert_rewrite_line, convert_rule_line,
                     convert_ruleset_lines, fetch_qx_ruleset)
from sync import (FILES, count_rules, discover_files, is_bad_drop,
                  is_bad_growth, is_bad_unsupported_rate,
                  upstream_content_problem, validate_outputs)


class TestMapping(unittest.TestCase):
    def test_basic_types(self):
        cases = {
            "DOMAIN-SUFFIX,example.com,PROXY": "host-suffix, example.com, proxy",
            "DOMAIN,example.com,DIRECT": "host, example.com, direct",
            "DOMAIN-KEYWORD,ads,REJECT": "host-keyword, ads, reject",
            "DOMAIN-WILDCARD,*.example.com,PROXY": "host-wildcard, *.example.com, proxy",
            "IP-CIDR,1.2.3.0/24,PROXY,no-resolve": "ip-cidr, 1.2.3.0/24, proxy, no-resolve",
            "IP-CIDR,2001:db8::/32,PROXY": "ip6-cidr, 2001:db8::/32, proxy",
            "IP6-CIDR,2001:db8::/32,DIRECT,no-resolve": "ip6-cidr, 2001:db8::/32, direct, no-resolve",
            "IP-CIDR6,2001:db8::/32,REJECT": "ip6-cidr, 2001:db8::/32, reject",
            "GEOIP,CN,DIRECT": "geoip, cn, direct",
            "GEOIP,CN,DIRECT,no-resolve": "geoip, cn, direct, no-resolve",
            "FINAL,DIRECT": "final, direct",
            "FINAL": "final, direct",
            "HOST-SUFFIX,example.com,PROXY": "host-suffix, example.com, proxy",
        }
        for src, want in cases.items():
            self.assertEqual(convert_rule_line(src), want, src)

    def test_policies(self):
        # Built-in policies normalize; group names (lazy_group) are kept.
        self.assertEqual(convert_rule_line("DOMAIN-SUFFIX,a.com,Proxy"),
                         "host-suffix, a.com, proxy")
        self.assertEqual(convert_rule_line("DOMAIN-SUFFIX,a.com,游戏平台"),
                         "host-suffix, a.com, 游戏平台")
        kind, url, pol = convert_rule_line(
            "RULE-SET,https://example.com/Shadowrocket/AI.list,AI")
        self.assertEqual((kind, pol), ("RULE-SET", "ai"))

    def test_inline_comment_after_policy(self):
        # Real upstream line (sr_cnip.conf): the comment must not pollute
        # the policy field.
        self.assertEqual(
            convert_rule_line("DOMAIN-SUFFIX,ampproject.org,PROXY # Google AMP issue#237"),
            "host-suffix, ampproject.org, proxy")
        self.assertEqual(convert_rule_line("FINAL,DIRECT # fallback"),
                         "final, direct")

    def test_user_agent_with_commas(self):
        line = "USER-AGENT,Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X),PROXY"
        self.assertEqual(
            convert_rule_line(line),
            "user-agent, Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X), proxy",
        )

    def test_user_agent_quotes_and_spaces_preserved(self):
        line = 'USER-AGENT,My App "Beta" 1.0 (iPhone),DIRECT'
        self.assertEqual(convert_rule_line(line),
                         'user-agent, My App "Beta" 1.0 (iPhone), direct')

    def test_empty_and_comment_passthrough(self):
        self.assertEqual(convert_rule_line(""), "")
        self.assertEqual(convert_rule_line("   "), "")
        self.assertEqual(convert_rule_line("# a comment"), "# a comment")
        self.assertEqual(convert_rule_line("; a comment"), "; a comment")

    def test_unsupported_becomes_comment(self):
        for line in ("PROCESS-NAME,com.example.app,REJECT",
                     "URL-REGEX,^https?://example.com/.+,REJECT",
                     "IP-ASN,56040,DIRECT"):
            out = convert_rule_line(line)
            self.assertTrue(out.startswith("# [skipped, QX unsupported] "), line)
            self.assertIn(line, out)  # original preserved

    def test_parse_failed_not_silently_dropped(self):
        for line in ("DOMAIN-SUFFIX",                # no value/policy
                     "DOMAIN-SUFFIX,example.com",    # no policy
                     "USER-AGENT,onlypattern",       # no policy
                     "DOMAIN-SUFFIX,example.com,# only a comment",
                     "STRAYWORD"):
            out = convert_rule_line(line)
            self.assertIsNotNone(out, line)
            self.assertTrue(out.startswith("# [parse failed] "), line)
            self.assertIn(line, out)

    def test_ruleset_lines_counts(self):
        lines = [
            "host-suffix, example.com, proxy",
            "URL-REGEX,^https?://example.com/.+,REJECT",
            "IP-ASN,56040,DIRECT",
            "HOST-SUFFIX,missing-policy.com",
            "# a comment",
            "",
        ]
        out, n_skipped, n_parse_failed = convert_ruleset_lines(lines, "proxy")
        self.assertEqual(n_skipped, 2)
        self.assertEqual(n_parse_failed, 1)
        self.assertIn("host-suffix, example.com, proxy", out)
        self.assertIn("# [skipped, QX unsupported] URL-REGEX,^https?://example.com/.+,REJECT", out)
        self.assertIn("# [parse failed] HOST-SUFFIX,missing-policy.com", out)

    def test_ruleset_fetch_failure_raises(self):
        # A failed RULE-SET download must fail the conversion, not produce
        # a comment that looks like success.
        with mock.patch("urllib.request.urlopen", side_effect=OSError("boom")) as m, \
                mock.patch("time.sleep"):
            with self.assertRaises(RuntimeError):
                fetch_qx_ruleset("https://example.com/Shadowrocket/AI.list", "proxy")
            self.assertEqual(m.call_count, 2)  # retries preserved


class TestRewrite(unittest.TestCase):
    def test_normal(self):
        self.assertEqual(
            convert_rewrite_line(r"^https?://(www.)?(g|google)\.cn https://www.google.com 302"),
            r"^https?://(www.)?(g|google)\.cn url 302 https://www.google.com")

    def test_pattern_with_spaces(self):
        self.assertEqual(
            convert_rewrite_line(r"^https://example.com/a b https://example.org/ 307"),
            r"^https://example.com/a b url 307 https://example.org/")

    def test_unsupported_format_skipped(self):
        for line in ("^https://example.com/ reject",
                     "onlyonefield",
                     "^https://a.com/ https://b.com/ notacode"):
            out = convert_rewrite_line(line)
            self.assertTrue(out.startswith("# [rewrite skipped] "), line)
            self.assertIn(line, out)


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
            n, sk, dd, pf = convert_file(src, out_list, out_conf, "https://example.com/t.conf", "UTC 2026-12-10 00:00:00")
            self.assertEqual((n, sk, dd, pf), (5, 0, 2, 0))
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

    def test_mitm_multiline_dedupe_and_comments(self):
        src_text = """[Rule]
DOMAIN-SUFFIX,example.com,PROXY
FINAL,DIRECT
[MITM]
h2 = true
hostname = *.a.com, *.b.com # first batch
hostname = *.b.com,*.c.com
# a comment line
ca-passphrase = secret
"""
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "t.conf"
            src.write_text(src_text, encoding="utf-8")
            out_list, out_conf = Path(d) / "t.list", Path(d) / "t.conf.out"
            convert_file(src, out_list, out_conf, "https://example.com/t.conf", "")
            conf = out_conf.read_text()
            self.assertIn("hostname = *.a.com,*.b.com,*.c.com", conf)
            self.assertNotIn("h2", conf)
            self.assertNotIn("secret", conf)

    def test_empty_rules_convert_to_zero(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "t.conf"
            src.write_text("[Rule]\n# nothing here\n", encoding="utf-8")
            out_list, out_conf = Path(d) / "t.list", Path(d) / "t.conf.out"
            n, sk, dd, pf = convert_file(src, out_list, out_conf, "https://example.com/t.conf", "")
            self.assertEqual(n, 0)


class TestSyncHelpers(unittest.TestCase):
    def test_count_rules(self):
        self.assertEqual(count_rules("# comment\n\nhost-suffix, a.com, proxy\nfinal, direct\n"), 2)

    def test_is_bad_drop(self):
        self.assertTrue(is_bad_drop(1000, 400))
        self.assertFalse(is_bad_drop(1000, 500))
        self.assertFalse(is_bad_drop(1000, 900))
        self.assertFalse(is_bad_drop(0, 0))

    def test_is_bad_growth(self):
        self.assertTrue(is_bad_growth(1000, 2001))
        self.assertFalse(is_bad_growth(1000, 2000))
        self.assertFalse(is_bad_growth(1000, 1100))
        self.assertFalse(is_bad_growth(0, 100000))

    def test_is_bad_unsupported_rate(self):
        self.assertFalse(is_bad_unsupported_rate(143607, 28, 0))
        self.assertFalse(is_bad_unsupported_rate(900, 100, 0))   # exactly 10%
        self.assertTrue(is_bad_unsupported_rate(800, 150, 60))   # 21%
        self.assertFalse(is_bad_unsupported_rate(0, 0, 0))

    def test_upstream_content_problem(self):
        # Real incident 2026-12-28: upstream nightly build committed a
        # Fastly 503 error page as lazy_group.conf.
        error_page = ('\n<?xml version="1.0" encoding="utf-8"?>\n'
                      '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN">\n'
                      '<html><head><title>503 Backend.max_conn reached</title>'
                      '</head><body><h1>Error 503</h1></body></html>\n')
        self.assertIsNotNone(upstream_content_problem(error_page))
        self.assertIsNotNone(upstream_content_problem("<html>oops</html>"))
        self.assertIsNotNone(upstream_content_problem("# just a comment\n"))
        self.assertIsNotNone(upstream_content_problem(""))
        self.assertIsNone(upstream_content_problem(
            "[General]\nbypass-system = true\n[Rule]\nFINAL,DIRECT\n"))
        self.assertIsNone(upstream_content_problem(
            "# header\n[Rule]\nDOMAIN-SUFFIX,example.com,PROXY\n"))

    def test_validate_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            lst, conf = Path(d) / "a.list", Path(d) / "a.conf"
            lst.write_text("# header\nhost-suffix, a.com, proxy\nfinal, direct\n")
            conf.write_text("[filter_local]\nhost-suffix, a.com, proxy\n")
            self.assertIsNone(validate_outputs(lst, conf, 2))
            # count mismatch
            self.assertIsNotNone(validate_outputs(lst, conf, 3))
            # failure marker
            lst.write_text("# [RULE-SET fetch failed: x]\nhost-suffix, a.com, proxy\n")
            self.assertIsNotNone(validate_outputs(lst, conf, 1))
            # empty / missing
            lst.write_text("")
            self.assertIsNotNone(validate_outputs(lst, conf, 0))
            self.assertIsNotNone(validate_outputs(Path(d) / "nope.list", conf, 0))

    def _discover_with(self, names):
        payload = json.dumps([{"name": n, "type": "file"} for n in names])
        with mock.patch.object(sync, "fetch_text", return_value=payload):
            return discover_files()

    def test_discover_normal(self):
        names, discovered = self._discover_with(FILES)
        self.assertTrue(discovered)
        self.assertEqual(sorted(names), sorted(FILES))

    def test_discover_one_missing_still_trusted(self):
        names, discovered = self._discover_with(FILES[:-1])
        self.assertTrue(discovered)
        self.assertEqual(len(names), len(FILES) - 1)

    def test_discover_partial_list_falls_back(self):
        # An incomplete API response must not enable bulk deletion.
        names, discovered = self._discover_with(FILES[:5])
        self.assertFalse(discovered)
        self.assertEqual(names, FILES)

    def test_discover_empty_and_error_fall_back(self):
        names, discovered = self._discover_with([])
        self.assertFalse(discovered)
        self.assertEqual(names, FILES)
        with mock.patch.object(sync, "fetch_text", side_effect=OSError("down")):
            names, discovered = discover_files()
        self.assertFalse(discovered)
        self.assertEqual(names, FILES)


if __name__ == "__main__":
    unittest.main()
