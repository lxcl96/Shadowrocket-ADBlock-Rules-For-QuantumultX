#!/usr/bin/env python3
"""
Shadowrocket -> Quantumult X converter
Source: Johnshall/Shadowrocket-ADBlock-Rules-Forever (release branch)
Target: Quantumult X filter list (.list) + full config (.conf)

Mapping (verified against Quantumult X official sample.conf):
  DOMAIN-SUFFIX  -> host-suffix
  DOMAIN         -> host
  DOMAIN-KEYWORD -> host-keyword
  DOMAIN-WILDCARD-> host-wildcard
  IP-CIDR (v4)   -> ip-cidr
  IP-CIDR (v6, contains ':') -> ip6-cidr
  IP6-CIDR       -> ip6-cidr
  GEOIP          -> geoip
  USER-AGENT     -> user-agent
  FINAL          -> final
  Policy: Proxy/PROXY -> proxy, Direct/DIRECT -> direct, Reject/REJECT -> reject.
    Other policy names (lazy_group service groups) are kept, lowercased.
    An inline comment after the policy ("PROXY # note") is stripped.
  Duplicates are removed (first occurrence kept); GEOIP no-resolve is preserved.
  USER-AGENT takes its policy from the last field, so commas in the pattern are kept.
  Dedup is case-insensitive, except user-agent rules (their patterns are case-sensitive).
  RULE-SET (Shadowrocket .list URL) -> expanded inline by fetching the
    QuantumultX variant of the same list. A fetch failure after retries
    raises, failing the whole file conversion: an incomplete expansion
    must never be published as a normal result.
  Unsupported rule types become "# [skipped, QX unsupported] <original>"
    comments and are logged; malformed lines become "# [parse failed]
    <original>" comments and are logged. Nothing is silently dropped.
  [URL Rewrite] ^https?://... 302 -> [rewrite_local] same pattern, url 302
  [MITM] hostname -> [mitm] hostname (multiple lines merged, deduped)

Order is preserved. FINAL must stay last in filter section.
"""
import re, sys, time, urllib.request
from pathlib import Path

# .conf 默认值：改这里就能换，不用翻函数体
DNS_SERVERS = [
    "https://dns.alidns.com/dns-query",
    "https://doh.pub/dns-query",
]
RESOURCE_PARSER_URL = "https://raw.githubusercontent.com/crossutility/Quantumult-X/master/resource-parser.js"
SERVER_CHECK_URL = "http://www.gstatic.com/generate_204"

POLICY = {"proxy": "proxy", "direct": "direct", "reject": "reject",
          "PROXY": "proxy", "DIRECT": "direct", "REJECT": "reject",
          "Proxy": "proxy", "Direct": "direct", "Reject": "reject"}

def qx_policy(p: str) -> str:
    # Strip an inline comment after the policy, e.g.
    # "DOMAIN-SUFFIX,ampproject.org,PROXY # Google AMP issue#237".
    # Policy names never contain '#', so everything from '#' on is comment.
    p = p.split("#", 1)[0].strip()
    return POLICY.get(p, p.lower())

def convert_rule_line(line: str, force_policy: str = None):
    """Convert one rule line.

    Returns a QX rule string, a comment string (kept comment / unsupported /
    parse failed, original preserved), a ("RULE-SET", url, policy) tuple,
    or None only for section headers (handled by the caller). Malformed
    lines are never silently dropped.
    """
    line = line.strip()
    if not line or line.startswith("#") or line.startswith(";") or line.startswith("//"):
        return line  # keep comments
    if line.startswith("["):
        return None  # section header handled by caller
    parts = [x.strip() for x in line.split(",")]
    typ = parts[0].upper()
    if typ == "FINAL":
        pol = qx_policy(parts[1]) if len(parts) >= 2 else ""
        return f"final, {pol or 'direct'}"
    if len(parts) < 2:
        return f"# [parse failed] {line}"
    if typ == "RULE-SET":
        pol = qx_policy(parts[2]) if len(parts) >= 3 else "proxy"
        return ("RULE-SET", parts[1], pol or "proxy")
    if typ == "USER-AGENT":
        # User-Agent 里可能含逗号：策略取最后一项，中间全部拼回 pattern
        if len(parts) < 3:
            return f"# [parse failed] {line}"
        p = force_policy if force_policy else qx_policy(parts[-1])
        if not p:
            return f"# [parse failed] {line}"
        return f"user-agent, {','.join(parts[1:-1]).strip()}, {p}"
    # All remaining supported types are TYPE,value,policy[,no-resolve].
    # Values (domains, keywords, CIDRs, country codes) never contain
    # commas, so a plain split is exact for them; only USER-AGENT above
    # needs comma-safe handling.
    if typ in ("DOMAIN-SUFFIX", "HOST-SUFFIX", "DOMAIN", "HOST",
               "DOMAIN-KEYWORD", "HOST-KEYWORD", "DOMAIN-WILDCARD", "HOST-WILDCARD",
               "IP-CIDR", "IP6-CIDR", "IP-CIDR6", "GEOIP"):
        if len(parts) < 3:
            return f"# [parse failed] {line}"
        pol = force_policy if force_policy else qx_policy(parts[2])
        if not pol:
            return f"# [parse failed] {line}"
        extra = ""
        if len(parts) >= 4 and parts[3].lower() == "no-resolve":
            extra = ", no-resolve"
        if typ in ("DOMAIN-SUFFIX", "HOST-SUFFIX"):
            return f"host-suffix, {parts[1]}, {pol}"
        if typ in ("DOMAIN", "HOST"):
            return f"host, {parts[1]}, {pol}"
        if typ in ("DOMAIN-KEYWORD", "HOST-KEYWORD"):
            return f"host-keyword, {parts[1]}, {pol}"
        if typ in ("DOMAIN-WILDCARD", "HOST-WILDCARD"):
            return f"host-wildcard, {parts[1]}, {pol}"
        if typ in ("IP-CIDR", "IP6-CIDR", "IP-CIDR6"):
            cidr = parts[1]
            qx_typ = "ip6-cidr" if ":" in cidr else "ip-cidr"
            return f"{qx_typ}, {cidr}, {pol}{extra}"
        # GEOIP,CN,DIRECT  /  GEOIP,CN,DIRECT,no-resolve
        return f"geoip, {parts[1].lower()}, {pol}{extra}"
    # Unknown / unsupported (e.g. PROCESS-NAME, URL-REGEX, IP-ASN):
    # keep the original as a comment, never pretend it converted.
    return f"# [skipped, QX unsupported] {line}"

def convert_ruleset_lines(lines, force_policy: str = "proxy"):
    """Convert the lines of a fetched RULE-SET list.

    Returns (out, n_skipped, n_parse_failed). Unsupported and malformed
    lines are kept as comments and logged, never silently dropped.
    """
    out, n_skipped, n_parse_failed = [], 0, 0
    for raw in lines:
        c = convert_rule_line(raw, force_policy=force_policy)
        if c is None or isinstance(c, tuple):
            continue
        if c.startswith("# [skipped"):
            n_skipped += 1
            print(f"WARN: unsupported rule skipped: {raw.strip()}", file=sys.stderr)
        elif c.startswith("# [parse failed]"):
            n_parse_failed += 1
            print(f"WARN: rule parse failed: {raw.strip()}", file=sys.stderr)
        out.append(c)
    return out, n_skipped, n_parse_failed


def fetch_qx_ruleset(sr_url: str, force_policy: str = "proxy"):
    """Map Shadowrocket RULE-SET url to QuantumultX variant and fetch it.

    Raises RuntimeError if the fetch fails after retries: the caller must
    fail the whole file conversion rather than publish an incomplete
    expansion as a normal result.
    """
    qx_url = sr_url.replace("/Shadowrocket/", "/QuantumultX/")
    last_err = None
    for _ in range(2):
        try:
            with urllib.request.urlopen(qx_url, timeout=20) as r:
                text = r.read().decode("utf-8", errors="ignore")
            out, n_skipped, n_parse_failed = convert_ruleset_lines(text.splitlines(), force_policy)
            return qx_url, out, n_skipped, n_parse_failed
        except Exception as e:
            last_err = e
            time.sleep(2)
    raise RuntimeError(f"RULE-SET fetch failed after retries: {qx_url} ({last_err})")

def parse_sr(path: Path):
    """Split an upstream .conf into ([Rule] lines, [URL Rewrite] lines,
    [MITM] hostname values from every hostname line)."""
    rules, rewrite, mitm_hosts = [], [], []
    section = None
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = raw.strip()
        if s.startswith("[General]"):
            section = "general"; continue
        if s.startswith("[Rule]"):
            section = "rule"; continue
        if s.startswith("[URL Rewrite]"):
            section = "rewrite"; continue
        if s.startswith("[MITM]"):
            section = "mitm"; continue
        if s.startswith("[") and s.endswith("]"):
            section = "other"; continue
        if section == "rule":
            rules.append(raw)
        elif section == "rewrite":
            if s and not s.startswith("#"):
                rewrite.append(s)
        elif section == "mitm":
            # Only the hostname key itself, not other MITM params;
            # accumulate across lines instead of last-line-wins.
            m = re.match(r"^hostname\s*=\s*(.+)$", s)
            if m:
                mitm_hosts.extend(h.strip() for h in m.group(1).split(","))
    return rules, rewrite, mitm_hosts


def convert_rewrite_line(r: str) -> str:
    """SR rewrite 'pattern target code' -> QX 'pattern url code target'.

    Parsed from the right (last field is the status code, second-last the
    target) so a pattern containing spaces still converts. Anything else
    becomes a skipped comment with a warning, never a guessed QX rule.
    """
    fields = r.split()
    if len(fields) >= 3 and fields[-1].isdigit():
        return f"{' '.join(fields[:-2])} url {fields[-1]} {fields[-2]}"
    print(f"WARN: rewrite skipped (unsupported format): {r}", file=sys.stderr)
    return f"# [rewrite skipped] {r}"

def convert_file(src: Path, out_list: Path, out_conf: Path, src_url: str, build_time: str):
    """Convert one upstream file. Returns (n_rules, skipped, duplicates,
    parse_failed). Raises if a RULE-SET fetch fails, so the caller keeps
    the previous output instead of publishing an incomplete file."""
    rules, rewrite, mitm_hosts = parse_sr(src)
    converted = []
    skipped = 0
    parse_failed = 0
    for raw in rules:
        c = convert_rule_line(raw)
        if c is None:
            continue
        if isinstance(c, tuple):
            _, url, pol = c
            qx_url, expanded, n_sk, n_pf = fetch_qx_ruleset(url, pol)
            skipped += n_sk
            parse_failed += n_pf
            converted.append(f"# RULE-SET expanded from {qx_url} (policy {pol})")
            converted.extend(expanded)
            continue
        if c.startswith("# [skipped"):
            skipped += 1
            print(f"WARN: unsupported rule skipped: {raw.strip()}", file=sys.stderr)
        elif c.startswith("# [parse failed]"):
            parse_failed += 1
            print(f"WARN: rule parse failed: {raw.strip()}", file=sys.stderr)
        converted.append(c)
    # Deduplicate exact rule lines, keep first occurrence (first match wins).
    # Comments and blank lines are kept as-is. Domains/IPs match
    # case-insensitively; user-agent patterns do not.
    seen, deduped, n_dup = set(), [], 0
    for line in converted:
        if line and not line.startswith("#"):
            key = line if line.startswith("user-agent,") else line.lower()
            if key in seen:
                n_dup += 1
                continue
            seen.add(key)
        deduped.append(line)
    converted = deduped
    # FINAL must be last: move any final line to end (there is only one)
    finals = [l for l in converted if l.startswith("final,")]
    body = [l for l in converted if not l.startswith("final,")]
    body.extend(finals)
    n_rules = len([l for l in body if l and not l.startswith('#')])

    # Parse-failed count only appears when non-zero, so headers of clean
    # files stay byte-identical to before.
    rules_header = f"# Rules: {n_rules} (skipped unsupported: {skipped}, duplicates removed: {n_dup}"
    if parse_failed:
        rules_header += f", parse failed: {parse_failed}"
    rules_header += ")"
    header = [
        f"# Quantumult X rules converted from Shadowrocket",
        f"# Source: {src_url}",
        f"# Upstream build: {build_time}",
        f"# Converted: {src.name} -> {out_list.name}",
        rules_header,
        "#",
        "# Usage in Quantumult X: [filter_remote] add this URL, or paste into [filter_local]",
        "#",
    ]
    out_list.write_text("\n".join(header + body) + "\n", encoding="utf-8")

    # Full .conf (proxy/direct/reject are Quantumult X built-in policies,
    # so no [policy] section is needed)
    conf = []
    conf.append(f"# Quantumult X config converted from {src.name}")
    conf.append(f"# Source: {src_url}")
    conf.append("")
    conf.append("[general]")
    conf.append(f"server_check_url={SERVER_CHECK_URL}")
    conf.append(f"resource_parser_url={RESOURCE_PARSER_URL}")
    conf.append("")
    conf.append("[dns]")
    for srv in DNS_SERVERS:
        conf.append(f"server={srv}")
    conf.append("")
    conf.append("[filter_local]")
    conf.extend(body)
    conf.append("")
    conf.append("[rewrite_local]")
    for r in rewrite:
        # SR: ^https?://(www.)?(g|google)\.cn https://www.google.com 302
        # QX: ^https?://... url 302 https://...
        conf.append(convert_rewrite_line(r))
    conf.append("")
    conf.append("[mitm]")
    # Drop %APPEND% markers (Shadowrocket-only; QX does not understand
    # them), strip inline comments, dedupe keeping first occurrence.
    hosts, seen_hosts = [], set()
    for h in mitm_hosts:
        h = h.split("#", 1)[0].strip()
        if h and h.upper() != "%APPEND%" and h not in seen_hosts:
            seen_hosts.add(h)
            hosts.append(h)
    if hosts:
        conf.append(f"hostname = {','.join(hosts)}")
    conf.append("")
    out_conf.write_text("\n".join(conf) + "\n", encoding="utf-8")
    return n_rules, skipped, n_dup, parse_failed

if __name__ == "__main__":
    src = Path(sys.argv[1]); out_list = Path(sys.argv[2]); out_conf = Path(sys.argv[3])
    src_url = sys.argv[4] if len(sys.argv) > 4 else ""
    build_time = sys.argv[5] if len(sys.argv) > 5 else ""
    n, sk, dd, pf = convert_file(src, out_list, out_conf, src_url, build_time)
    print(f"{src.name}: {n} rules, skipped {sk}, duplicates removed {dd}, parse failed {pf} -> {out_list.name}, {out_conf.name}")
