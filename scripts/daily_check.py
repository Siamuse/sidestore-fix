#!/usr/bin/env python3
"""Daily SideStore ecosystem check (stdlib only).

Ruler model: upstream stable releases are the 1cm marks, our patch is
the 1mm ticks between. This script only *detects*:
  1. a new upstream stable release (base should be overwritten),
  2. anisette server health (official nodes down / no healthy node),
  3. auth error-code signal in recent issues across the ecosystem.
Diagnosis, patch writing and user notification stay with the agent.

Writes state.json + daily-report.md, and emits GitHub Actions outputs:
  upstream_changed, new_tag, alert, alert_reasons
Stop immediately on HTTP 429 / rate-limit responses.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

ERROR_CODES = ["-20970", "-29004", "-22410", "-22406", "-80045",
               "-80046", "-23782", "-45061", "503", "502"]
ISSUE_REPOS = ["SideStore/SideStore", "nab138/iloader",
               "FrizzleM/SideInstaller", "altstoreio/AltStore"]
SERVERS_URL = "https://servers.sidestore.io/servers.json"
UA = {"User-Agent": "sidestore-fix-daily-check",
      "Accept": "application/vnd.github+json"}


class RateLimited(Exception):
    pass


def http_get(url, timeout=8, token=None):
    headers = dict(UA)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.headers.get_content_type(), resp.read(65536)
    except urllib.error.HTTPError as e:
        if e.code == 429 or (e.code == 403 and
                             e.headers.get("x-ratelimit-remaining") == "0"):
            raise RateLimited(f"{url} -> {e.code}")
        ctype = e.headers.get_content_type() if e.headers else None
        return e.code, ctype, e.read(65536)
    except Exception as e:  # timeout, DNS, connection reset, ...
        return None, None, str(e).encode()


def classify_body(body):
    text = body[:2000].decode("utf-8", "replace").strip()
    if not text:
        return "empty"
    if text.startswith(("{", "[")):
        try:
            json.loads(body.decode("utf-8", "replace"))
            return "json"
        except Exception:
            return "broken-json"
    if text.lower().startswith(("<!doctype", "<html")):
        return "html"
    return "other"


def latest_stable_tag(token):
    status, _, body = http_get(
        "https://api.github.com/repos/SideStore/SideStore/releases/latest",
        token=token)
    if status != 200:
        return None, f"releases/latest HTTP {status}"
    data = json.loads(body)
    if data.get("prerelease") or data.get("draft"):
        return None, "latest release is prerelease/draft"
    return data.get("tag_name"), data.get("published_at")


def probe_anisette():
    status, _, body = http_get(SERVERS_URL)
    if status != 200:
        return [], f"servers.json HTTP {status}"
    try:
        servers = json.loads(body)["servers"]
    except Exception as e:
        return [], f"servers.json parse error: {e}"
    def probe_one(srv):
        addr = srv["address"].rstrip("/")
        root_status, _, root_body = http_get(addr + "/", timeout=5)
        ci_status, _, ci_body = http_get(addr + "/v3/client_info", timeout=5)
        client_info = None
        if classify_body(ci_body) == "json":
            try:
                client_info = json.loads(ci_body).get("client_info")
            except Exception:
                pass
        healthy = (root_status == 200 and classify_body(root_body) == "json"
                   and bool(client_info) and "akd" in client_info
                   and "Xcode" not in client_info)
        return {
            "name": srv["name"], "address": addr,
            "official": srv["name"].startswith("SideStore"),
            "root_status": root_status, "root_kind": classify_body(root_body),
            "client_info_status": ci_status, "client_info": client_info,
            "client_info_format_ok": bool(client_info)
                and "<Mac OS X;" in client_info,
            "healthy": healthy,
        }
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(probe_one, servers))
    return results, None


def issue_signal(token):
    since = (datetime.now(timezone.utc) - timedelta(hours=48)).strftime("%Y-%m-%d")
    repo_q = " ".join(f"repo:{r}" for r in ISSUE_REPOS)
    counts = {}
    for code in ERROR_CODES:
        q = f'{repo_q} created:>={since} "{code}"'
        url = ("https://api.github.com/search/issues?per_page=1&q="
               + urllib.parse.quote(q))
        status, _, body = http_get(url, token=token)
        if status != 200:
            counts[code] = None
            continue
        counts[code] = json.loads(body).get("total_count")
    return counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default="state.json")
    ap.add_argument("--report", default="daily-report.md")
    ap.add_argument("--dry-run", action="store_true",
                    help="probe and print, do not write state/report")
    args = ap.parse_args()
    token = os.environ.get("GITHUB_TOKEN")

    try:
        with open(args.state) as f:
            state = json.load(f)
    except Exception:
        state = {"base_tag": None, "patch_status": "applied",
                 "last_check": None}

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    reasons = []

    try:
        tag, tag_info = latest_stable_tag(token)
        nodes, anisette_err = probe_anisette()
        counts = issue_signal(token)
    except RateLimited as e:
        print(f"RATE LIMITED, stopping: {e}", file=sys.stderr)
        return 2

    # 1. Upstream stable change (1cm mark moved)
    prev_seen = state.get("last_seen_stable_tag") or state.get("base_tag")
    upstream_changed = bool(tag and prev_seen and tag != prev_seen)
    if tag and not prev_seen:
        reasons.append(f"first stable tag recorded: {tag} (no build triggered)")
    if upstream_changed:
        reasons.append(f"upstream stable {prev_seen} -> {tag}: "
                       "overwrite base, drop merged patch parts, rebuild")

    # 2. Anisette health
    official = [n for n in nodes if n["official"]]
    healthy = [n for n in nodes if n["healthy"]]
    if anisette_err:
        reasons.append(f"anisette server list unreachable: {anisette_err}")
    elif official and not any(n["root_status"] == 200
                              and n["root_kind"] == "json" for n in official):
        reasons.append("all official anisette nodes down/non-JSON "
                       f"({[(n['name'], n['root_status'], n['root_kind']) for n in official]})")
    if nodes and not healthy:
        reasons.append("no healthy anisette node (200 JSON + current akd identity)")

    # 2b. Direct compatibility probe (PRIMARY signal; issues secondary)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from compat_probe import probe as compat_probe
    official_down = bool(official) and not any(
        n["root_status"] == 200 and n["root_kind"] == "json" for n in official)
    verdict, compat_reasons, compat_result = compat_probe(nodes, official_down)
    prev_verdict = (state.get("compat") or {}).get("verdict")
    verdict_changed = prev_verdict is not None and verdict != prev_verdict
    if verdict in ("broken", "degraded"):
        reasons.append(f"compat verdict {verdict}: " + "; ".join(compat_reasons))
    if verdict_changed:
        reasons.append(f"compat verdict changed {prev_verdict} -> {verdict}")

    # 3. Error-code spike (secondary signal) vs previous state
    prev_counts = state.get("error_counts_48h") or {}
    total = sum(c for c in counts.values() if c)
    for code, c in counts.items():
        if c is None:
            continue
        prev = prev_counts.get(code) or 0
        if c >= 10 and c > 2 * prev + 5:
            reasons.append(f"error {code} spike: {prev} -> {c} issues/48h")
    if total >= 40:
        reasons.append(f"auth error signal high: {total} issues/48h across codes")

    # "broken" = environment rejection / 5xx HTML only; TLS/network
    # failure is "degraded" (probe inconclusive) from compat_probe.
    # Both alert, but only broken means compatibility is actually lost.
    alert = upstream_changed or verdict in ("broken", "degraded") or verdict_changed or any(
        r.startswith(("all official", "no healthy", "error ", "auth error",
                      "anisette server list")) for r in reasons)

    # Carry over keys owned by other workflows (upstream-update owns
    # base_tag/base_commit/sidesign_commit/patch_pieces/
    # last_upstream_update; macos-check owns macos). Rebuilding the
    # dict from scratch here used to silently drop them.
    new_state = dict(state)
    new_state.update({
        "base_tag": state.get("base_tag"),
        "last_seen_stable_tag": tag or prev_seen,
        "patch_status": state.get("patch_status", "applied"),
        "last_check": now,
        "anisette": {
            "official_down": bool(official) and not any(
                n["root_status"] == 200 and n["root_kind"] == "json"
                for n in official),
            "healthy_nodes": [n["name"] for n in healthy],
            "nodes": nodes,
        },
        "error_counts_48h": counts,
        "compat": {"verdict": verdict, "reasons": compat_reasons,
                   "result": compat_result},
        "alert_reasons": reasons,
    })

    lines = [f"# Daily check {now}", "",
             f"- Latest stable SideStore: `{tag}` ({tag_info})",
             f"- Base tag in state: `{state.get('base_tag')}` / "
             f"previously seen: `{prev_seen}`",
             f"- Patch status: {new_state['patch_status']}",
             f"- Healthy anisette nodes: "
             f"{[n['name'] for n in healthy] or 'NONE'}",
             f"- Compat verdict (primary): **{verdict}** "
             f"(was {prev_verdict}) {compat_result}",
             f"- Error counts (48h, secondary): {counts}", ""]
    if reasons:
        lines += ["## Signals"] + [f"- {r}" for r in reasons]
    else:
        lines += ["No signals. Environment looks unchanged."]
    report = "\n".join(lines) + "\n"

    print(report)
    if not args.dry_run:
        with open(args.state, "w") as f:
            json.dump(new_state, f, indent=2, ensure_ascii=False)
            f.write("\n")
        with open(args.report, "w") as f:
            f.write(report)

    out = os.environ.get("GITHUB_OUTPUT")
    if out and not args.dry_run:
        with open(out, "a") as f:
            f.write(f"upstream_changed={str(upstream_changed).lower()}\n")
            f.write(f"new_tag={tag or ''}\n")
            f.write(f"alert={str(alert).lower()}\n")
            f.write(f"compat_verdict={verdict}\n")
            f.write(f"compat_recovered={str(verdict == 'ok' and prev_verdict in ('broken', 'degraded')).lower()}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
