#!/usr/bin/env python3
"""Download upstream SR configs and convert them all to Quantumult X.

Failure policy (fail loud, never silently stale):
- A file that fails to download, converts to 0 rules, or loses more than
  half its rules vs the previous committed version is recorded as failed
  and its previous output is kept. Files that succeed are still converted.
- The process exits non-zero if any file failed, so the Actions run goes
  red; the workflow commits the good files first and then fails the job.
"""
import re, sys, urllib.request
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

# A new version with fewer than half the previous rules is treated as a
# broken upstream publish, not a real shrink.
MAX_DROP_RATIO = 0.5


def count_rules(text: str) -> int:
    """Real rule lines: non-empty, non-comment."""
    return sum(1 for l in text.splitlines() if l and not l.startswith("#"))


def main():
    root = Path(__file__).parent
    tmp = root / "upstream"; tmp.mkdir(exist_ok=True)
    out = root / "rules"; out.mkdir(exist_ok=True)
    failed = []
    for name in FILES:
        url = f"{UPSTREAM}/{name}"
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                text = r.read().decode("utf-8", errors="ignore")
        except Exception as e:
            print(f"FAIL {name}: download failed: {e}", file=sys.stderr)
            failed.append(name)
            continue
        src = tmp / name; src.write_text(text, encoding="utf-8")
        m = re.search(r"build time:\s*(.+)", text)
        build = m.group(1).strip() if m else ""
        stem = name[:-5]  # strip .conf
        qx_name = stem.replace("sr_", "qx_").replace("lazy", "qx_lazy")
        list_path = out / f"{qx_name}.list"
        conf_path = out / f"{qx_name}.conf"
        # Keep the previous output so it can be restored if the new one is bad
        old_list = list_path.read_text(encoding="utf-8") if list_path.exists() else None
        old_conf = conf_path.read_text(encoding="utf-8") if conf_path.exists() else None
        old_n = count_rules(old_list) if old_list else 0

        def restore():
            if old_list is not None:
                list_path.write_text(old_list, encoding="utf-8")
            else:
                list_path.unlink(missing_ok=True)
            if old_conf is not None:
                conf_path.write_text(old_conf, encoding="utf-8")
            else:
                conf_path.unlink(missing_ok=True)

        try:
            n, sk, dd = convert_file(src, list_path, conf_path, url, build)
        except Exception as e:
            restore()
            print(f"FAIL {name}: convert failed: {e}; kept previous output", file=sys.stderr)
            failed.append(name)
            continue
        problem = None
        if n == 0:
            problem = "converted to 0 rules"
        elif old_n > 0 and n < old_n * MAX_DROP_RATIO:
            problem = f"rules dropped {old_n} -> {n} (over {int(MAX_DROP_RATIO * 100)}%)"
        if problem:
            restore()
            print(f"FAIL {name}: {problem}; kept previous output", file=sys.stderr)
            failed.append(name)
            continue
        print(f"{name} -> {qx_name}.list/.conf : {n} rules, skipped {sk}, duplicates removed {dd}, upstream build {build}")
    if failed:
        print(f"FAILED {len(failed)}/{len(FILES)}: {', '.join(failed)}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
