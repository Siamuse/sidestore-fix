#!/usr/bin/env python3
"""Try to re-apply our SideSign patch pieces onto a new upstream ref.

Ruler model: upstream stable releases are the 1cm marks, our patch is
the 1mm ticks between. When the 1cm mark moves, this script answers
three questions per patch piece, per file, per hunk:

  clean        - hunk applies as-is to the new upstream tree
  incorporated - hunk reverse-applies, i.e. upstream already merged
                 this change; the hunk can be dropped automatically
  conflict     - hunk neither applies nor reverse-applies; a human /
                 agent must rebase it by hand

Strategies, in order:
  1. whole-patch `git apply --check`
  2. whole-patch `git apply --check -R` (fully incorporated)
  3. per-file, then per-hunk forward/reverse checks
  4. `git apply --3way` in a scratch copy (needs the base blobs in
     the SideSign repo; reported, never silently used to produce a
     tree with conflict markers)

With --apply, the *reduced* patch (incorporated hunks removed) is
applied to the target tree. Reduced pieces are written to --out-dir
so the caller can commit the shrunken patch back: when upstream
merges our fixes, the patch shrinks by itself.

Exit codes: 0 = clean or reduced patch applies, 3 = conflicts,
2 = usage / IO error. Stdlib only.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)$")


def run(cmd, cwd=None):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def git_apply_check(target, patch_text, reverse=False):
    """True if patch_text applies (or reverse-applies) cleanly."""
    if not patch_text.strip():
        return True
    with tempfile.NamedTemporaryFile("w", suffix=".patch",
                                     delete=False) as f:
        f.write(patch_text)
        path = f.name
    try:
        # cwd=target, not git -C: works for a plain directory and for
        # a submodule checkout alike (a copied submodule's .git file
        # points at a relative path that may not resolve).
        cmd = ["git", "apply", "--check"]
        if reverse:
            cmd.append("-R")
        cmd.append(path)
        code, _, _ = run(cmd, cwd=target)
        return code == 0
    finally:
        os.unlink(path)


def parse_patch(text):
    """Split a unified diff into file diffs, each with header + hunks.

    Returns [{path, header, hunks: [{header_line, body, context}],
              raw}] where header is everything before the first hunk
    (diff --git / index / --- / +++ lines) and body includes the
    @@ line itself.
    """
    files = []
    chunks = re.split(r"(?m)^(?=diff --git )", text)
    for chunk in chunks:
        if not chunk.strip():
            continue
        m = re.match(r"diff --git a/(\S+) b/(\S+)", chunk)
        path = m.group(2) if m else "?"
        lines = chunk.splitlines(keepends=True)
        header_lines, hunks, cur = [], [], None
        for line in lines:
            if line.startswith("@@ "):
                if cur is not None:
                    hunks.append(cur)
                cur = {"header_line": line.rstrip("\n"), "body": line}
            elif cur is None:
                header_lines.append(line)
            else:
                cur["body"] += line
        if cur is not None:
            hunks.append(cur)
        for h in hunks:
            m = HUNK_RE.match(h["header_line"])
            h["context"] = (m.group(5) if m else "")[:120]
            # First changed line, for a human-readable conflict list.
            changed = [ln.rstrip("\n") for ln in h["body"].splitlines()[1:]
                       if ln.startswith(("+", "-"))
                       and not ln.startswith(("+++", "---"))]
            h["first_change"] = changed[0][:120] if changed else ""
        files.append({"path": path, "header": "".join(header_lines),
                      "hunks": hunks, "raw": chunk})
    return files


def classify_file(target, fd):
    """Classify one file diff: clean / incorporated / partial / conflict."""
    if git_apply_check(target, fd["raw"]):
        return {"path": fd["path"], "status": "clean",
                "hunks": [{"header": h["header_line"],
                           "context": h["context"],
                           "first_change": h["first_change"],
                           "status": "clean"} for h in fd["hunks"]],
                "kept_hunks": list(range(len(fd["hunks"])))}
    if git_apply_check(target, fd["raw"], reverse=True):
        return {"path": fd["path"], "status": "incorporated",
                "hunks": [{"header": h["header_line"],
                           "context": h["context"],
                           "first_change": h["first_change"],
                           "status": "incorporated"} for h in fd["hunks"]],
                "kept_hunks": []}
    # Per-hunk: a hunk is incorporated if it reverse-applies alone,
    # clean if it forward-applies alone. Offsets in the @@ header may
    # be stale after upstream edits; git apply searches by context.
    results, kept = [], []
    for i, h in enumerate(fd["hunks"]):
        single = fd["header"] + h["body"]
        if git_apply_check(target, single, reverse=True):
            status = "incorporated"
        elif git_apply_check(target, single):
            status = "clean"
            kept.append(i)
        else:
            status = "conflict"
            kept.append(i)
        results.append({"header": h["header_line"],
                        "context": h["context"],
                        "first_change": h["first_change"],
                        "status": status})
    statuses = {r["status"] for r in results}
    if "conflict" in statuses:
        fstatus = "conflict"
    elif statuses == {"incorporated"}:
        fstatus = "incorporated"
    else:
        fstatus = "partial"  # some hunks merged upstream, rest clean
    return {"path": fd["path"], "status": fstatus, "hunks": results,
            "kept_hunks": kept}


def reduced_patch_text(files, classifications):
    """Patch text with incorporated files/hunks removed."""
    out = []
    for fd, cls in zip(files, classifications):
        if cls["status"] == "incorporated":
            continue
        if cls["status"] == "clean":
            out.append(fd["raw"])
            continue
        kept = [fd["hunks"][i]["body"] for i in cls["kept_hunks"]]
        if kept:
            out.append(fd["header"] + "".join(kept))
    return "".join(out)


def try_3way(target, patch_text):
    """Attempt git apply --3way in a scratch worktree. Report only.

    Needs the pre-image blobs named in the patch index lines to exist
    in the target repo; a shallow submodule clone usually lacks them,
    in which case this reports unavailable instead of failing. Only
    attempted on a clean target tree (the workflow clones fresh);
    a dirty tree would make the worktree result meaningless.
    """
    if not patch_text.strip():
        return {"attempted": False, "result": "empty patch"}
    code, status, _ = run(["git", "-C", target, "status", "--porcelain"])
    if code != 0:
        return {"attempted": True, "result": "unavailable",
                "detail": "target is not a git checkout"}
    if status:
        return {"attempted": True, "result": "unavailable",
                "detail": "target tree is dirty"}
    scratch = tempfile.mkdtemp(prefix="try-rebase-3way-")
    os.rmdir(scratch)
    try:
        code, _, err = run(["git", "-C", target, "worktree", "add",
                            "--detach", scratch, "HEAD"])
        if code != 0:
            return {"attempted": True, "result": "unavailable",
                    "detail": err[:500]}
        with tempfile.NamedTemporaryFile("w", suffix=".patch",
                                         delete=False) as f:
            f.write(patch_text)
            path = f.name
        try:
            code, out, err = run(["git", "apply", "--3way", path],
                                 cwd=scratch)
        finally:
            os.unlink(path)
        if code == 0:
            return {"attempted": True, "result": "clean",
                    "detail": (out + err)[:500]}
        _, status, _ = run(["git", "-C", scratch, "status",
                            "--porcelain"])
        if "UU" in status or "AA" in status:
            return {"attempted": True, "result": "conflicts",
                    "detail": status[:500]}
        return {"attempted": True, "result": "unavailable",
                "detail": (err or out)[:500]}
    except Exception as e:
        return {"attempted": True, "result": "unavailable",
                "detail": str(e)[:500]}
    finally:
        run(["git", "-C", target, "worktree", "remove", "--force",
             scratch])
        shutil.rmtree(scratch, ignore_errors=True)


def process_piece(target, patch_path):
    with open(patch_path) as f:
        text = f.read()
    name = os.path.basename(patch_path)
    if not text.strip():
        return {"piece": name, "status": "dropped", "files": [],
                "reduced": "", "strategy": "empty piece"}
    if git_apply_check(target, text):
        files = parse_patch(text)
        return {"piece": name, "status": "clean",
                "files": [{"path": fd["path"], "status": "clean",
                           "hunks": [{"header": h["header_line"],
                                      "context": h["context"],
                                      "first_change": h["first_change"],
                                      "status": "clean"}
                                     for h in fd["hunks"]]}
                          for fd in files],
                "reduced": text, "strategy": "git apply --check"}
    if git_apply_check(target, text, reverse=True):
        files = parse_patch(text)
        return {"piece": name, "status": "incorporated",
                "files": [{"path": fd["path"], "status": "incorporated",
                           "hunks": [{"header": h["header_line"],
                                      "context": h["context"],
                                      "first_change": h["first_change"],
                                      "status": "incorporated"}
                                     for h in fd["hunks"]]}
                          for fd in files],
                "reduced": "", "strategy": "git apply --check -R"}
    files = parse_patch(text)
    classifications = [classify_file(target, fd) for fd in files]
    reduced = reduced_patch_text(files, classifications)
    statuses = {c["status"] for c in classifications}
    if "conflict" in statuses:
        status = "conflict"
    elif statuses <= {"incorporated"}:
        status = "incorporated"
    elif "incorporated" in statuses or "partial" in statuses:
        status = "reduced"
    else:
        status = "clean"
    result = {"piece": name, "status": status,
              "files": [{k: c[k] for k in ("path", "status", "hunks")}
                        for c in classifications],
              "reduced": reduced,
              "strategy": "per-file/per-hunk forward+reverse check"}
    if status == "conflict":
        result["three_way"] = try_3way(target, text)
    elif reduced.strip() and not git_apply_check(target, reduced):
        # Hunks classified clean individually but not together
        # (interdependent hunks): treat as conflict, do not apply.
        result["status"] = "conflict"
        result["strategy"] += "; reduced patch failed joint check"
        result["three_way"] = try_3way(target, text)
    return result


def markdown_report(report):
    lines = [f"## Patch rebase onto `{report['target_ref']}`", "",
             f"Overall: **{report['overall']}**", ""]
    for piece in report["pieces"]:
        lines.append(f"### `{piece['piece']}` — {piece['status']}")
        lines.append(f"Strategy: {piece['strategy']}")
        tw = piece.get("three_way")
        if tw:
            lines.append(f"3-way attempt: {tw['result']}"
                         + (f" ({tw['detail']})" if tw.get("detail")
                            else ""))
        for fd in piece["files"]:
            if fd["status"] == "clean":
                continue
            lines.append(f"- `{fd['path']}`: {fd['status']}")
            for h in fd["hunks"]:
                if h["status"] != "clean":
                    lines.append(
                        f"  - {h['status']}: `{h['header']}` "
                        f"{h['context']} | {h['first_change']}")
        lines.append("")
    if report["overall"] == "conflict":
        lines += ["Conflicting hunks above need a manual rebase. "
                  "The old base stays in state.json; nothing was "
                  "applied or built from the new upstream."]
    elif report["overall"] == "reduced":
        lines += ["Some hunks were already incorporated upstream and "
                  "were dropped automatically; the reduced patch "
                  "applies cleanly."]
    elif report["overall"] == "incorporated":
        lines += ["Upstream has incorporated the whole patch. "
                  "Build vanilla upstream; patch pieces are dropped."]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True,
                    help="SideSign checkout to apply onto")
    ap.add_argument("--patch", action="append", default=[],
                    help="patch piece file (repeatable, applied in order)")
    ap.add_argument("--patches-dir",
                    help="directory of *.patch pieces, sorted by name")
    ap.add_argument("--target-ref", default="unknown",
                    help="label for the upstream ref being tested")
    ap.add_argument("--out-dir",
                    help="write reduced pieces here (same basenames; "
                         "empty file = piece fully incorporated)")
    ap.add_argument("--report", help="write JSON report here")
    ap.add_argument("--markdown", help="write markdown report here")
    ap.add_argument("--apply", action="store_true",
                    help="apply the reduced patch to --target "
                         "(only when there are no conflicts)")
    args = ap.parse_args()

    patch_paths = list(args.patch)
    if args.patches_dir:
        patch_paths += [os.path.join(args.patches_dir, n)
                        for n in sorted(os.listdir(args.patches_dir))
                        if n.endswith(".patch")]
    if not patch_paths:
        print("no patch pieces given", file=sys.stderr)
        return 2
    if not os.path.isdir(args.target):
        print(f"target not a directory: {args.target}", file=sys.stderr)
        return 2

    # Pieces are classified against the pristine target, then applied
    # in order. Pieces touch disjoint files by construction (see
    # README), so classification does not depend on earlier pieces;
    # the joint check below guards that assumption.
    pieces = [process_piece(args.target, p) for p in patch_paths]
    statuses = {p["status"] for p in pieces}
    if "conflict" in statuses:
        overall = "conflict"
    elif statuses <= {"incorporated", "dropped"}:
        overall = "incorporated"
    elif statuses & {"reduced", "incorporated"}:
        overall = "reduced"
    else:
        overall = "clean"

    combined_reduced = "".join(p["reduced"] for p in pieces)
    if overall != "conflict" and combined_reduced.strip() and \
            not git_apply_check(args.target, combined_reduced):
        overall = "conflict"
        for p in pieces:
            p.setdefault("three_way", try_3way(
                args.target, open(os.path.join(
                    os.path.dirname(patch_paths[0]), p["piece"]))
                .read() if patch_paths else ""))

    report = {"target_ref": args.target_ref, "overall": overall,
              "pieces": [{k: v for k, v in p.items() if k != "reduced"}
                         for p in pieces]}
    md = markdown_report(report)
    print(md)

    if args.out_dir:
        os.makedirs(args.out_dir, exist_ok=True)
        for p in pieces:
            with open(os.path.join(args.out_dir, p["piece"]), "w") as f:
                f.write(p["reduced"])
    if args.report:
        with open(args.report, "w") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
            f.write("\n")
    if args.markdown:
        with open(args.markdown, "w") as f:
            f.write(md)

    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"rebase_overall={overall}\n")
            f.write(f"rebase_conflict="
                    f"{str(overall == 'conflict').lower()}\n")

    if overall == "conflict":
        return 3
    if args.apply and combined_reduced.strip():
        with tempfile.NamedTemporaryFile("w", suffix=".patch",
                                         delete=False) as f:
            f.write(combined_reduced)
            path = f.name
        try:
            code, _, err = run(["git", "apply", path], cwd=args.target)
            if code != 0:
                print(f"apply failed: {err}", file=sys.stderr)
                return 2
        finally:
            os.unlink(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
