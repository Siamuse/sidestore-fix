#!/usr/bin/env python3
"""Validate, sign and verify hotpatch/patch.json.

The Ed25519 private key NEVER lives in this repo or in GitHub
Actions. Signing happens on the maintainer's machine before push;
Actions only runs --verify. The app embeds the public key
(hotpatch/public-key.txt mirrors it for CI) and rejects anything
whose signature does not verify, so repo compromise alone cannot
forge a patch.

Usage:
  sign_hotpatch.py --sign   [--key PATH] [--patch PATH]
      Key path from --key or $HOTPATCH_SIGNING_KEY. Refuses keys
      located inside the repository.
  sign_hotpatch.py --verify [--patch PATH] [--sig PATH]
      Verify signature + schema (what CI runs on push).
  sign_hotpatch.py --validate-only [--patch PATH]

Requires the openssl CLI (Ed25519 via pkeyutl). No pip deps.
"""
import argparse
import base64
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile

MAX_PATCH_BYTES = 256 * 1024
FORBIDDEN_HEADERS = {
    "authorization", "cookie", "host", "content-length", "content-type",
    "connection", "transfer-encoding", "x-apple-identity-token",
    "x-apple-i-md", "x-apple-i-md-m", "x-apple-i-md-lu", "x-apple-i-md-rinfo",
}
ALLOWED_HEADERS = {"user-agent", "accept-language", "x-xcode-version", "x-mme-client-info"}
PROTECTED_CPD_KEYS = {"X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-LU",
                      "X-Apple-I-MD-RINFO", "X-Mme-Device-Id"}
# DER prefix for an Ed25519 SubjectPublicKeyInfo wrapping 32 raw bytes.
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def header_allowed(name: str) -> bool:
    lower = name.lower()
    if lower in FORBIDDEN_HEADERS:
        return False
    if lower in ALLOWED_HEADERS:
        return True
    return (lower.startswith("x-apple-") and len(name) <= 64
            and re.fullmatch(r"[A-Za-z0-9-]+", name) is not None)


def safe_value(value, max_len=512) -> bool:
    return (isinstance(value, str) and len(value) <= max_len
            and all(0x20 <= ord(c) != 0x7F for c in value))


def parse_ts(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc)


def validate(patch: dict, raw: bytes) -> list:
    """Mirror of HotPatch.validationProblems in SideSign. The app is
    the authority; this catches mistakes before push."""
    problems = []
    if len(raw) > MAX_PATCH_BYTES:
        problems.append(f"oversize: {len(raw)} bytes > {MAX_PATCH_BYTES}")
    if patch.get("schemaVersion") != 1:
        problems.append("schemaVersion must be 1")
    if not isinstance(patch.get("version"), int) or patch["version"] < 1:
        problems.append("version must be an int >= 1")
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        issued = parse_ts(patch["issuedAt"])
        expiry = parse_ts(patch["expiresAt"])
        if expiry <= issued:
            problems.append("expiresAt must be after issuedAt")
        if issued > now + datetime.timedelta(days=1):
            problems.append("issuedAt is in the future")
        if now > expiry:
            problems.append(f"patch expired at {patch['expiresAt']}")
        elif expiry - now < datetime.timedelta(days=14):
            print(f"WARNING: patch expires in {(expiry - now).days} days "
                  f"({patch['expiresAt']}); publish a renewed version soon",
                  file=sys.stderr)
        if expiry - issued > datetime.timedelta(days=366):
            problems.append("validity window longer than one year")
    except (KeyError, ValueError) as e:
        problems.append(f"issuedAt/expiresAt invalid: {e}")

    def check_headers(headers, field):
        if headers is None:
            return
        if not isinstance(headers, dict) or len(headers) > 20:
            problems.append(f"{field}: must be an object of <= 20 headers")
            return
        for name, value in headers.items():
            if not header_allowed(name):
                problems.append(f"{field}: header not allowlisted: {name}")
            if not safe_value(value):
                problems.append(f"{field}: unsafe value for {name}")

    check_headers(patch.get("grandSlamHeaders"), "grandSlamHeaders")
    for name in patch.get("removeGrandSlamHeaders") or []:
        if not header_allowed(name):
            problems.append(f"removeGrandSlamHeaders: not allowlisted: {name}")
    for rule in patch.get("clientInfoReplacements") or []:
        if not safe_value(rule.get("find", ""), 128) or not rule.get("find") \
                or not safe_value(rule.get("replace", ""), 128):
            problems.append("clientInfoReplacements: unsafe rule")
    for field in ("serialFallback", "serialOverride"):
        value = patch.get(field)
        if value is not None and not re.fullmatch(r"[A-Za-z0-9]{4,32}", value or ""):
            problems.append(f"{field}: not a plausible serial")
    for key, value in (patch.get("cpd") or {}).items():
        if key in PROTECTED_CPD_KEYS:
            problems.append(f"cpd: protected key {key}")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", key):
            problems.append(f"cpd: unsafe key {key}")
        if isinstance(value, str) and not safe_value(value):
            problems.append(f"cpd: unsafe value for {key}")
    for key in patch.get("removeCpdKeys") or []:
        if key in PROTECTED_CPD_KEYS:
            problems.append(f"removeCpdKeys: protected key {key}")
    servers = patch.get("anisetteServers") or []
    if len(servers) > 20:
        problems.append("anisetteServers: too many")
    for server in servers:
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~/-]*)?", server or ""):
            problems.append(f"anisetteServers: not a plain https URL: {server}")
    for rule in patch.get("errorRules") or []:
        if rule.get("action") != "retry":
            problems.append(f"errorRules: unsupported action {rule.get('action')}")
        check_headers(rule.get("headers"), f"errorRules[{rule.get('errorCode')}].headers")
        serial = rule.get("serialOverride")
        if serial is not None and not re.fullmatch(r"[A-Za-z0-9]{4,32}", serial):
            problems.append("errorRules: implausible serialOverride")
    return problems


def openssl_sign(key_path: str, data: bytes) -> bytes:
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        tmp = f.name
    try:
        out = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", key_path, "-rawin", "-in", tmp],
            capture_output=True, check=True)
        return out.stdout
    finally:
        os.unlink(tmp)


def openssl_verify(public_key_b64: str, data: bytes, signature: bytes) -> bool:
    der = ED25519_SPKI_PREFIX + base64.b64decode(public_key_b64)
    with tempfile.TemporaryDirectory() as d:
        pub = os.path.join(d, "pub.der")
        msg = os.path.join(d, "msg")
        sig = os.path.join(d, "sig")
        open(pub, "wb").write(der)
        open(msg, "wb").write(data)
        open(sig, "wb").write(signature)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
             "-inkey", pub, "-rawin", "-in", msg, "-sigfile", sig],
            capture_output=True)
        return result.returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sign", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--validate-only", action="store_true")
    ap.add_argument("--key", default=os.environ.get("HOTPATCH_SIGNING_KEY"))
    ap.add_argument("--patch", default=os.path.join(repo_root(), "hotpatch", "patch.json"))
    ap.add_argument("--sig", default=None)
    args = ap.parse_args()
    sig_path = args.sig or args.patch + ".sig"

    raw = open(args.patch, "rb").read()
    patch = json.loads(raw)
    problems = validate(patch, raw)
    if problems:
        for p in problems:
            print(f"INVALID: {p}", file=sys.stderr)
        return 1
    print(f"patch v{patch['version']} schema OK ({len(raw)} bytes)")

    if args.validate_only:
        return 0

    if args.sign:
        if not args.key:
            print("ERROR: no key: pass --key or set HOTPATCH_SIGNING_KEY", file=sys.stderr)
            return 1
        key_abs = os.path.realpath(args.key)
        if key_abs.startswith(os.path.realpath(repo_root()) + os.sep):
            print("ERROR: refusing to sign with a key inside the repository. "
                  "The private key must never be committed.", file=sys.stderr)
            return 1
        if not os.path.exists(key_abs):
            print(f"ERROR: key not found: {key_abs}", file=sys.stderr)
            return 1
        signature = openssl_sign(key_abs, raw)
        with open(sig_path, "w") as f:
            f.write(base64.b64encode(signature).decode() + "\n")
        print(f"signed -> {sig_path}")
        # Self-check against the public key the app embeds.
        return verify(args.patch, sig_path)

    if args.verify:
        return verify(args.patch, sig_path)

    ap.print_help()
    return 1


def verify(patch_path: str, sig_path: str) -> int:
    raw = open(patch_path, "rb").read()
    pub_b64 = open(os.path.join(repo_root(), "hotpatch", "public-key.txt")).read().strip()
    try:
        signature = base64.b64decode(open(sig_path).read().strip())
    except Exception as e:
        print(f"INVALID: cannot read signature: {e}", file=sys.stderr)
        return 1
    if openssl_verify(pub_b64, raw, signature):
        print("signature OK")
        return 0
    print("INVALID: signature verification failed", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
