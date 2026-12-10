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
  Policy: Proxy/PROXY -> proxy, Direct/DIRECT -> direct, Reject/REJECT -> reject
  Duplicates are removed (first occurrence kept); GEOIP no-resolve is preserved.
  USER-AGENT takes its policy from the last field, so commas in the pattern are kept.
  Dedup is case-insensitive, except user-agent rules (their patterns are case-sensitive).
  RULE-SET (Shadowrocket .list URL) -> expanded inline by fetching the
    QuantumultX variant of the same list, or dropped with a comment if fetch fails.
  [URL Rewrite] ^https?://... 302 -> [rewrite_local] same pattern, url 302
  [MITM] hostname -> [mitm] hostname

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
    return POLICY.get(p.strip(), p.strip().lower())

def convert_rule_line(line: str, force_policy: str = None):
    line = line.strip()
    if not line or line.startswith("#") or line.startswith(";") or line.startswith("//"):
        return line  # keep comments
    if line.startswith("["):
        return None  # section header handled by caller
    parts = [x.strip() for x in line.split(",")]
    typ = parts[0].upper()
    if typ == "FINAL":
        return f"final, {qx_policy(parts[1])}" if len(parts) >= 2 else "final, direct"
    if len(parts) < 2:
        return None
    pol = force_policy if force_policy else (qx_policy(parts[2]) if len(parts) >= 3 else "proxy")
    if typ == "DOMAIN-SUFFIX" or typ == "HOST-SUFFIX":
        return f"host-suffix, {parts[1]}, {pol}" if len(parts) >= 3 else None
    if typ == "DOMAIN" or typ == "HOST":
        return f"host, {parts[1]}, {pol}" if len(parts) >= 3 else None
    if typ == "DOMAIN-KEYWORD" or typ == "HOST-KEYWORD":
        return f"host-keyword, {parts[1]}, {pol}" if len(parts) >= 3 else None
    if typ == "DOMAIN-WILDCARD" or typ == "HOST-WILDCARD":
        return f"host-wildcard, {parts[1]}, {pol}" if len(parts) >= 3 else None
    if typ in ("IP-CIDR", "IP6-CIDR"):
        cidr = parts[1]
        qx_typ = "ip6-cidr" if ":" in cidr else "ip-cidr"
        extra = ""
        if len(parts) >= 4 and parts[3].lower() == "no-resolve":
            extra = ", no-resolve"
        return f"{qx_typ}, {cidr}, {pol}{extra}" if len(parts) >= 3 else None
    if typ == "GEOIP":
        # GEOIP,CN,DIRECT  /  GEOIP,CN,DIRECT,no-resolve
        extra = ""
        if len(parts) >= 4 and parts[3].lower() == "no-resolve":
            extra = ", no-resolve"
        return f"geoip, {parts[1].lower()}, {pol}{extra}" if len(parts) >= 3 else None
    if typ == "USER-AGENT":
        # User-Agent 里可能含逗号：策略取最后一项，中间全部拼回 pattern
        if len(parts) < 3:
            return None
        p = force_policy if force_policy else qx_policy(parts[-1])
        return f"user-agent, {','.join(parts[1:-1]).strip()}, {p}"
    if typ == "RULE-SET":
        return ("RULE-SET", parts[1], qx_policy(parts[2]) if len(parts) >= 3 else "proxy")
    # Unknown / unsupported (e.g. PROCESS-NAME, URL-REGEX): drop with note
    return f"# [skipped, QX unsupported] {line}"

def convert_ruleset_lines(lines, force_policy: str = "proxy"):
    """Convert the lines of a fetched RULE-SET list. Returns (out, n_skipped)."""
    out, n_skipped = [], 0
    for raw in lines:
        c = convert_rule_line(raw, force_policy=force_policy)
        if c is None or isinstance(c, tuple):
            continue
        if c.startswith("# [skipped"):
            n_skipped += 1
        out.append(c)
    return out, n_skipped


def fetch_qx_ruleset(sr_url: str, force_policy: str = "proxy"):
    """Map Shadowrocket RULE-SET url to QuantumultX variant and fetch it."""
    qx_url = sr_url.replace("/Shadowrocket/", "/QuantumultX/")
    last_err = None
    for _ in range(2):
        try:
            with urllib.request.urlopen(qx_url, timeout=20) as r:
                text = r.read().decode("utf-8", errors="ignore")
            out, n_skipped = convert_ruleset_lines(text.splitlines(), force_policy)
            return qx_url, out, n_skipped
        except Exception as e:
            last_err = e
            time.sleep(2)
    return qx_url, [f"# [RULE-SET fetch failed: {qx_url} ({last_err})]"], 0

def parse_sr(path: Path):
    rules, rewrite, mitm_host = [], [], ""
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
            if s.startswith("hostname"):
                mitm_host = s.split("=", 1)[1].strip()
    return rules, rewrite, mitm_host

def convert_file(src: Path, out_list: Path, out_conf: Path, src_url: str, build_time: str):
    rules, rewrite, mitm_host = parse_sr(src)
    converted = []
    skipped = 0
    for raw in rules:
        c = convert_rule_line(raw)
        if c is None:
            continue
        if isinstance(c, tuple):
            _, url, pol = c
            qx_url, expanded, n_sk = fetch_qx_ruleset(url, pol)
            skipped += n_sk
            converted.append(f"# RULE-SET expanded from {qx_url} (policy {pol})")
            converted.extend(expanded)
            continue
        if c.startswith("# [skipped"):
            skipped += 1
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

    header = [
        f"# Quantumult X rules converted from Shadowrocket",
        f"# Source: {src_url}",
        f"# Upstream build: {build_time}",
        f"# Converted: {src.name} -> {out_list.name}",
        f"# Rules: {n_rules} (skipped unsupported: {skipped}, duplicates removed: {n_dup})",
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
        # SR: ^https?://(www.)?(g|google)\\.cn https://www.google.com 302
        # QX: ^https?://... url 302 https://...
        m = re.match(r"^(\S+)\s+(\S+)\s+(\d+)$", r)
        if m:
            conf.append(f"{m.group(1)} url {m.group(3)} {m.group(2)}")
        else:
            conf.append(f"# [rewrite skipped] {r}")
    conf.append("")
    conf.append("[mitm]")
    if mitm_host:
        # Drop %APPEND% markers: Shadowrocket-only, Quantumult X does not understand them
        hosts = [h.strip() for h in mitm_host.split(",")]
        hosts = [h for h in hosts if h and h.upper() != "%APPEND%"]
        if hosts:
            conf.append(f"hostname = {','.join(hosts)}")
    conf.append("")
    out_conf.write_text("\n".join(conf) + "\n", encoding="utf-8")
    return n_rules, skipped, n_dup

if __name__ == "__main__":
    src = Path(sys.argv[1]); out_list = Path(sys.argv[2]); out_conf = Path(sys.argv[3])
    src_url = sys.argv[4] if len(sys.argv) > 4 else ""
    build_time = sys.argv[5] if len(sys.argv) > 5 else ""
    n, sk, dd = convert_file(src, out_list, out_conf, src_url, build_time)
    print(f"{src.name}: {n} rules, skipped {sk}, duplicates removed {dd} -> {out_list.name}, {out_conf.name}")
