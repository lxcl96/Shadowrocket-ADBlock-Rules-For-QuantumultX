#!/usr/bin/env python3
"""Download upstream SR configs and convert them all to Quantumult X.

Failure policy (fail loud, never silently stale), with one exception:
- If upstream publishes content that is not a Shadowrocket config at all
  (e.g. an HTML 503 error page committed by its nightly build, as
  happened to lazy_group.conf on 2026-12-28), that file is skipped with
  a warning and its previous output is kept; the run does NOT go red
  for an upstream publishing glitch we cannot fix from here. The
  warning is printed and emitted as a GitHub Actions ::warning::
  annotation so it stays visible. If there is no previous output to
  keep, it is still a failure. Every other problem below fails loud.
- A file that fails to download, fails to convert (including a RULE-SET
  fetch failure inside the conversion), converts to 0 rules, fails the
  post-conversion output validation, or changes rule count abnormally
  (loses over half, more than doubles, or over 10% unsupported /
  parse-failed) is recorded as failed and its previous output is kept.
  Files that succeed are still converted. A convert function returning
  without exception is not by itself proof of success: the written
  output is re-checked (exists, non-empty, rule count matches).
- The process exits non-zero if any file failed, so the Actions run goes
  red; the workflow commits the good files first and then fails the job.
- The count guards have one escape hatch: --force (manual
  workflow_dispatch with force_accept), to use only after checking the
  upstream change is real (e.g. upstream legitimately removed many
  dead rules). Without it, a legitimate big change would be blocked
  forever. --force bypasses the count guards only; 0 rules and output
  validation failures still fail.
- Downloads retry transient errors (3 tries); 404/403 fail immediately.
- The file list is discovered from the upstream release branch each run
  (falls back to the built-in list if the API is unreachable). Outputs
  whose upstream source is gone are deleted, so no stale ruleset stays
  subscribable — but only when discovery succeeded and the list looks
  complete: if more than a couple of known files are missing, the list
  is treated as an API anomaly, the built-in list is used, and nothing
  is deleted. One bad API response must never wipe the rules.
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
# broken upstream publish, not a real shrink. Symmetrically, more than
# doubling is treated as anomalous. Both need a manual --force to accept
# after a human checks the upstream change is real.
MAX_DROP_RATIO = 0.5
MAX_GROWTH_RATIO = 2.0
# Unsupported + parse-failed share above this is treated as upstream
# switching to syntax the converter does not understand yet.
MAX_UNSUPPORTED_RATIO = 0.10
# Discovery missing more than this many known files is treated as an
# incomplete API response: fall back to the built-in list, delete nothing.
MAX_MISSING_KNOWN = 2
DOWNLOAD_TRIES = 3
DOWNLOAD_RETRY_DELAY = 3


def count_rules(text: str) -> int:
    """Real rule lines: non-empty, non-comment."""
    return sum(1 for l in text.splitlines() if l and not l.startswith("#"))


def is_bad_drop(old_n: int, new_n: int) -> bool:
    """True if the new version lost over half the previous rules."""
    return old_n > 0 and new_n < old_n * MAX_DROP_RATIO


def is_bad_growth(old_n: int, new_n: int) -> bool:
    """True if the new version more than doubled the previous rules."""
    return old_n > 0 and new_n > old_n * MAX_GROWTH_RATIO


def is_bad_unsupported_rate(n_rules: int, skipped: int, parse_failed: int) -> bool:
    """True if unsupported + parse-failed exceed the allowed share."""
    total = n_rules + skipped + parse_failed
    return total > 0 and (skipped + parse_failed) / total > MAX_UNSUPPORTED_RATIO


def validate_outputs(list_path, conf_path, n_rules: int):
    """Post-conversion integrity check on the written files.

    Returns a problem string, or None if the output is complete and
    consistent. A convert function returning without exception is not
    proof the output on disk is usable.
    """
    for p in (list_path, conf_path):
        if not p.exists() or p.stat().st_size == 0:
            return f"output {p.name} missing or empty"
    text = list_path.read_text(encoding="utf-8")
    if "# [RULE-SET fetch failed" in text:
        return "output contains a RULE-SET fetch failure marker"
    actual = count_rules(text)
    if actual != n_rules:
        return f"output rule count {actual} != converted count {n_rules}"
    return None


def upstream_content_problem(text: str):
    """Problem string if the download is not a Shadowrocket config.

    Upstream's nightly build can commit an HTML error page (e.g. a
    Fastly 503) in place of a .conf file; that converts to 0 rules and
    must be recognised as an upstream publishing glitch, not a
    converter failure. A real config always has a [Rule] section.
    Returns None for plausible config content.
    """
    stripped = text.lstrip()
    if stripped.startswith(("<?xml", "<!DOCTYPE", "<html", "<HTML")):
        return "upstream published an HTML/XML error page instead of a config"
    if "[Rule]" not in text:
        return "upstream content has no [Rule] section (not a Shadowrocket config)"
    return None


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

    Falls back to the built-in list if the API is unreachable, returns
    nothing, or returns a list missing more than MAX_MISSING_KNOWN known
    files (treated as an incomplete response: using it would bulk-delete
    outputs whose sources may still exist). Deletion only ever happens
    on a trusted discovered list.
    """
    try:
        text = fetch_text(UPSTREAM_API, tries=2)
        items = json.loads(text)
        names = sorted(f["name"] for f in items if f.get("type") == "file" and f["name"].endswith(".conf"))
        if names:
            missing = [f for f in FILES if f not in names]
            if len(missing) > MAX_MISSING_KNOWN:
                print(f"WARN: upstream file list looks incomplete "
                      f"({len(names)} files, missing {len(missing)} known: {', '.join(missing)}); "
                      f"using built-in list, no deletions", file=sys.stderr)
            else:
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
                        help="accept abnormal rule-count changes (drop over half, more than doubling, "
                             "high unsupported rate); use only after checking the upstream change is real")
    args = parser.parse_args(argv)
    root = Path(__file__).parent
    tmp = root / "upstream"; tmp.mkdir(exist_ok=True)
    out = root / "rules"; out.mkdir(exist_ok=True)
    files, discovered = discover_files()
    if discovered:
        print(f"discovered {len(files)} upstream files")
    failed = []
    warned = []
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
        problem = upstream_content_problem(text)
        if problem:
            # Upstream publishing glitch: keep the previous output and
            # warn instead of failing the whole run (see module docstring).
            if (out / f"{qx_name}.list").exists():
                print(f"WARN {name}: {problem}; kept previous output", file=sys.stderr)
                print(f"::warning::{name}: {problem}; kept previous output")
                warned.append(name)
            else:
                print(f"FAIL {name}: {problem}; no previous output to keep", file=sys.stderr)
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
            n, sk, dd, pf = convert_file(src, list_path, conf_path, url, build)
        except Exception as e:
            restore_outputs(list_path, conf_path, old_list, old_conf)
            print(f"FAIL {name}: convert failed: {e}; kept previous output", file=sys.stderr)
            failed.append(name)
            continue
        # Only a validated, sane conversion may replace the old output.
        problem = validate_outputs(list_path, conf_path, n)
        if problem is None and n == 0:
            problem = "converted to 0 rules"
        elif problem is None and is_bad_drop(old_n, n) and not args.force:
            problem = f"rules dropped {old_n} -> {n} (over {int((1 - MAX_DROP_RATIO) * 100)}%)"
        elif problem is None and is_bad_growth(old_n, n) and not args.force:
            problem = f"rules grew {old_n} -> {n} (over {MAX_GROWTH_RATIO:g}x)"
        elif problem is None and is_bad_unsupported_rate(n, sk, pf) and not args.force:
            problem = (f"unsupported+parse-failed {sk + pf}/{n + sk + pf} "
                       f"(over {int(MAX_UNSUPPORTED_RATIO * 100)}%)")
        if problem:
            restore_outputs(list_path, conf_path, old_list, old_conf)
            print(f"FAIL {name}: {problem}; kept previous output", file=sys.stderr)
            failed.append(name)
            continue
        pf_note = f", parse failed {pf}" if pf else ""
        print(f"{name} -> {qx_name}.list/.conf : {n} rules, skipped {sk}, duplicates removed {dd}{pf_note}, upstream build {build}")
    # Delete outputs whose upstream source is gone (only when discovery worked,
    # so a failed discovery can never wipe the rules)
    if discovered:
        for p in sorted(out.glob("qx_*")):
            if p.stem not in expected:
                print(f"REMOVE stale output: {p.name} (upstream source gone)")
                p.unlink()
    if warned:
        print(f"WARNED {len(warned)}/{len(files)} (upstream glitch, previous output kept): "
              f"{', '.join(warned)}", file=sys.stderr)
    if failed:
        print(f"FAILED {len(failed)}/{len(files)}: {', '.join(failed)}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
