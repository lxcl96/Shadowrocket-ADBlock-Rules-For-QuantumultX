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
  RULE-SET (Shadowrocket .list URL) -> expanded inline by fetching the
    QuantumultX variant of the same list, or dropped with a comment if fetch fails.
  [URL Rewrite] ^https?://... 302 -> [rewrite_local] same pattern, url 302
  [MITM] hostname -> [mitm] hostname

Order is preserved. FINAL must stay last in filter section.
"""
import re, sys, urllib.request
from pathlib import Path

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
    if len(parts) < 2:
        return None
    typ = parts[0].upper()
    if typ == "FINAL":
        return f"final, {qx_policy(parts[1])}"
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
        return f"geoip, {parts[1].lower()}, {pol}" if len(parts) >= 3 else None
    if typ == "USER-AGENT":
        return f"user-agent, {parts[1]}, {pol}" if len(parts) >= 3 else None
    if typ == "RULE-SET":
        return ("RULE-SET", parts[1], qx_policy(parts[2]) if len(parts) >= 3 else "proxy")
    # Unknown / unsupported (e.g. PROCESS-NAME, URL-REGEX): drop with note
    return f"# [skipped, QX unsupported] {line}"

def fetch_qx_ruleset(sr_url: str, force_policy: str = "proxy"):
    """Map Shadowrocket RULE-SET url to QuantumultX variant and fetch it."""
    qx_url = sr_url.replace("/Shadowrocket/", "/QuantumultX/")
    try:
        with urllib.request.urlopen(qx_url, timeout=20) as r:
            text = r.read().decode("utf-8", errors="ignore")
        out = []
        for raw in text.splitlines():
            c = convert_rule_line(raw, force_policy=force_policy)
            if c is None or isinstance(c, tuple):
                continue
            out.append(c)
        return qx_url, out
    except Exception as e:
        return qx_url, [f"# [RULE-SET fetch failed: {qx_url} ({e})]"]

def parse_sr(path: Path):
    general, rules, rewrite, mitm_host = [], [], [], ""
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
        if section == "general":
            general.append(raw)
        elif section == "rule":
            rules.append(raw)
        elif section == "rewrite":
            if s and not s.startswith("#"):
                rewrite.append(s)
        elif section == "mitm":
            if s.startswith("hostname"):
                mitm_host = s.split("=", 1)[1].strip()
    return general, rules, rewrite, mitm_host

def convert_file(src: Path, out_list: Path, out_conf: Path, src_url: str, build_time: str):
    general, rules, rewrite, mitm_host = parse_sr(src)
    converted = []
    skipped = 0
    for raw in rules:
        c = convert_rule_line(raw)
        if c is None:
            continue
        if isinstance(c, tuple):
            _, url, pol = c
            qx_url, expanded = fetch_qx_ruleset(url, pol)
            converted.append(f"# RULE-SET expanded from {qx_url} (policy {pol})")
            converted.extend(expanded)
            continue
        if c.startswith("# [skipped"):
            skipped += 1
        converted.append(c)
    # FINAL must be last: move any final line to end (there is only one)
    finals = [l for l in converted if l.startswith("final,")]
    body = [l for l in converted if not l.startswith("final,")]
    body.extend(finals)

    header = [
        f"# Quantumult X rules converted from Shadowrocket",
        f"# Source: {src_url}",
        f"# Upstream build: {build_time}",
        f"# Converted: {src.name} -> {out_list.name}",
        f"# Rules: {len([l for l in body if l and not l.startswith('#')])} (skipped unsupported: {skipped})",
        "#",
        "# Usage in Quantumult X: [filter_remote] add this URL, or paste into [filter_local]",
        "#",
    ]
    out_list.write_text("\n".join(header + body) + "\n", encoding="utf-8")

    # Full .conf
    conf = []
    conf.append(f"# Quantumult X config converted from {src.name}")
    conf.append(f"# Source: {src_url}")
    conf.append("")
    conf.append("[general]")
    conf.append("server_check_url=http://www.gstatic.com/generate_204")
    conf.append("resource_parser_url=https://raw.githubusercontent.com/crossutility/Quantumult-X/master/resource-parser.js")
    conf.append("")
    conf.append("[dns]")
    conf.append("server=https://dns.alidns.com/dns-query")
    conf.append("server=https://doh.pub/dns-query")
    conf.append("")
    conf.append("[policy]")
    conf.append("static=Proxy, proxy, direct")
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
        conf.append(f"hostname = {mitm_host}")
    conf.append("")
    out_conf.write_text("\n".join(conf) + "\n", encoding="utf-8")
    return len(body), skipped

if __name__ == "__main__":
    src = Path(sys.argv[1]); out_list = Path(sys.argv[2]); out_conf = Path(sys.argv[3])
    src_url = sys.argv[4] if len(sys.argv) > 4 else ""
    build_time = sys.argv[5] if len(sys.argv) > 5 else ""
    n, sk = convert_file(src, out_list, out_conf, src_url, build_time)
    print(f"{src.name}: {n} rules, skipped {sk} -> {out_list.name}, {out_conf.name}")
