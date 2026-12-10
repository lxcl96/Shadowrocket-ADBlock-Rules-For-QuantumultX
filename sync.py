#!/usr/bin/env python3
"""Download upstream SR configs and convert them all to Quantumult X.

Failure policy (fail loud, never silently stale):
- A file that fails to download, converts to 0 rules, or loses more than
  half its rules vs the previous committed version is recorded as failed
  and its previous output is kept. Files that succeed are still converted.
- The process exits non-zero if any file failed, so the Actions run goes
  red; the workflow commits the good files first and then fails the job.
- The drop guard has one escape hatch: --force (manual workflow_dispatch
  with force_accept), to use only after checking the upstream change is
  real. Without it, a legitimate big shrink would be blocked forever.
  --force bypasses the drop check only; 0 rules still fails.
- Downloads retry transient errors (3 tries); 404/403 fail immediately.
- The file list is discovered from the upstream release branch each run
  (falls back to the built-in list if the API is unreachable). Outputs
  whose upstream source is gone are deleted, so no stale ruleset stays
  subscribable.
"""
import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from convert import convert_file

UPSTREAM = "https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release"
UPSTREAM_API = "https://api.github.com/repos/Johnshall/Shadowrocket-ADBlock-Rules-Forever/contents/?ref=release"
# Built-in fallback if upstream discovery fails; sr_*.conf -> qx_*.list / qx_*.conf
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
DOWNLOAD_TRIES = 3
DOWNLOAD_RETRY_DELAY = 3


def count_rules(text: str) -> int:
    """Real rule lines: non-empty, non-comment."""
    return sum(1 for l in text.splitlines() if l and not l.startswith("#"))


def is_bad_drop(old_n: int, new_n: int) -> bool:
    """True if the new version lost over half the previous rules."""
    return old_n > 0 and new_n < old_n * MAX_DROP_RATIO


def qx_name_for(name: str) -> str:
    stem = name[:-5]  # strip .conf
    return stem.replace("sr_", "qx_").replace("lazy", "qx_lazy")


def fetch_text(url: str, timeout: int = 30, tries: int = DOWNLOAD_TRIES) -> str:
    """GET with retries on transient errors; 404/403 fail immediately."""
    last = None
    for attempt in range(1, tries + 1):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return r.read().decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            if e.code in (404, 403):
                raise
            last = e
        except Exception as e:
            last = e
        if attempt < tries:
            time.sleep(DOWNLOAD_RETRY_DELAY)
    raise last


def discover_files():
    """List .conf files on the upstream release branch via the GitHub API.
    Falls back to the built-in list if the API is unreachable."""
    try:
        text = fetch_text(UPSTREAM_API, tries=2)
        items = json.loads(text)
        names = sorted(f["name"] for f in items if f.get("type") == "file" and f["name"].endswith(".conf"))
        if names:
            return names, True
    except Exception as e:
        print(f"WARN: upstream file discovery failed ({e}); using built-in list", file=sys.stderr)
    return list(FILES), False


def restore_outputs(list_path, conf_path, old_list, old_conf):
    if old_list is not None:
        list_path.write_text(old_list, encoding="utf-8")
    else:
        list_path.unlink(missing_ok=True)
    if old_conf is not None:
        conf_path.write_text(old_conf, encoding="utf-8")
    else:
        conf_path.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Sync upstream Shadowrocket rules to Quantumult X")
    parser.add_argument("--force", action="store_true",
                        help="accept the new output even if a file lost over half its rules (use only after checking the upstream change is real)")
    args = parser.parse_args(argv)
    root = Path(__file__).parent
    tmp = root / "upstream"; tmp.mkdir(exist_ok=True)
    out = root / "rules"; out.mkdir(exist_ok=True)
    files, discovered = discover_files()
    if discovered:
        print(f"discovered {len(files)} upstream files")
    failed = []
    expected = set()
    for name in files:
        qx_name = qx_name_for(name)
        expected.add(qx_name)
        url = f"{UPSTREAM}/{name}"
        try:
            text = fetch_text(url)
        except Exception as e:
            print(f"FAIL {name}: download failed: {e}", file=sys.stderr)
            failed.append(name)
            continue
        src = tmp / name; src.write_text(text, encoding="utf-8")
        m = re.search(r"build time:\s*(.+)", text)
        build = m.group(1).strip() if m else ""
        list_path = out / f"{qx_name}.list"
        conf_path = out / f"{qx_name}.conf"
        # Keep the previous output so it can be restored if the new one is bad
        old_list = list_path.read_text(encoding="utf-8") if list_path.exists() else None
        old_conf = conf_path.read_text(encoding="utf-8") if conf_path.exists() else None
        old_n = count_rules(old_list) if old_list else 0
        try:
            n, sk, dd = convert_file(src, list_path, conf_path, url, build)
        except Exception as e:
            restore_outputs(list_path, conf_path, old_list, old_conf)
            print(f"FAIL {name}: convert failed: {e}; kept previous output", file=sys.stderr)
            failed.append(name)
            continue
        problem = None
        if n == 0:
            problem = "converted to 0 rules"
        elif is_bad_drop(old_n, n) and not args.force:
            problem = f"rules dropped {old_n} -> {n} (over {int(MAX_DROP_RATIO * 100)}%)"
        if problem:
            restore_outputs(list_path, conf_path, old_list, old_conf)
            print(f"FAIL {name}: {problem}; kept previous output", file=sys.stderr)
            failed.append(name)
            continue
        print(f"{name} -> {qx_name}.list/.conf : {n} rules, skipped {sk}, duplicates removed {dd}, upstream build {build}")
    # Delete outputs whose upstream source is gone (only when discovery worked,
    # so a failed discovery can never wipe the rules)
    if discovered:
        for p in sorted(out.glob("qx_*")):
            if p.stem not in expected:
                print(f"REMOVE stale output: {p.name} (upstream source gone)")
                p.unlink()
    if failed:
        print(f"FAILED {len(failed)}/{len(files)}: {', '.join(failed)}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
