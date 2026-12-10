#!/usr/bin/env python3
"""Download upstream SR configs and convert them all to Quantumult X."""
import re, urllib.request
from pathlib import Path
from convert import convert_file

UPSTREAM = "https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release"
# sr_*.conf -> qx_*.list / qx_*.conf ; lazy*.conf -> qx_lazy*.list (rule-only, nodes not carried over)
FILES = [
    "sr_top500_banlist_ad.conf", "sr_top500_whitelist_ad.conf",
    "sr_top500_banlist.conf", "sr_top500_whitelist.conf",
    "sr_cnip_ad.conf", "sr_cnip.conf",
    "sr_direct_banad.conf", "sr_proxy_banad.conf",
    "sr_backcn.conf", "sr_backcn_ad.conf",
    "sr_ad_only.conf", "sr_adb.conf",
    "lazy.conf", "lazy_group.conf",
]

def main():
    root = Path(__file__).parent
    tmp = root / "upstream"; tmp.mkdir(exist_ok=True)
    out = root / "rules"; out.mkdir(exist_ok=True)
    for name in FILES:
        url = f"{UPSTREAM}/{name}"
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                text = r.read().decode("utf-8", errors="ignore")
        except Exception as e:
            print(f"FAIL {name}: {e}"); continue
        src = tmp / name; src.write_text(text, encoding="utf-8")
        m = re.search(r"build time:\s*(.+)", text)
        build = m.group(1).strip() if m else ""
        stem = name[:-5]  # strip .conf
        qx_name = stem.replace("sr_", "qx_").replace("lazy", "qx_lazy")
        n, sk = convert_file(src, out / f"{qx_name}.list", out / f"{qx_name}.conf", url, build)
        print(f"{name} -> {qx_name}.list/.conf : {n} rules, skipped {sk}, upstream build {build}")

if __name__ == "__main__":
    main()
