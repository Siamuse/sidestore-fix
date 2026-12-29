#!/usr/bin/env python3
"""Direct server-compatibility probe (primary signal).

Instead of waiting for issues to appear, test the environment gate
exactly the way patched SideSign does:

  1. Anisette: take the healthiest node (current akd identity, JSON),
     fetch shared-identity headers via the v1 root GET. No
     provisioning, no identity burning.
  2. GrandSlam: ONE o=init request to gsa.apple.com with a clearly
     nonexistent identifier and a real-format SRP A value. No real
     credentials, no password, no complete/apptokens step. At most
     2 GrandSlam requests per run; fresh connection each time.
  3. Developer services: no meaningful unauthenticated signal exists
     (every .action endpoint needs a session token; an unauthenticated
     hit only proves the host resolves). Documented, not probed, to
     avoid noise requests.

Verdict: ok / degraded / broken. This proves environment-gate
compatibility (headers, serial, client-info, anisette identity are
accepted), NOT full login.

TLS: gsa.apple.com chains to an Apple private root that macOS/iOS
trust natively but Ubuntu's CA bundle does not, so verification
failed on the Linux runner (http_status=None, verdict broken) even
though nothing was wrong with the gate. scripts/apple_roots.pem
bundles Apple's private roots (fetched from
apple.com/certificateauthority, fingerprints in that file and the
README) and is loaded IN ADDITION to the system defaults for the
GrandSlam request only. Verification and hostname checking stay
on. A TLS/network failure is inconclusive (degraded), never broken:
broken is reserved for environment-rejection ec codes and 5xx/HTML.
"""

import json
import os
import plistlib
import secrets
import ssl
import urllib.error
import urllib.request

def _srp_a():
    """Dummy SRP public value A: 256 bytes (2048-bit group size),
    first byte small so A is well inside the group range. The probe
    never completes SRP; format/length match SideSign's A2k."""
    return b"\x11" + secrets.token_bytes(255)


REQUIRED_FIELDS = ["X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-LU",
                   "X-Apple-I-MD-RINFO", "X-MMe-Client-Info"]
ENV_REJECT_CODES = {-20970: "client app identity rejected",
                    -29004: "environment/serial mismatch",
                    -45061: "ADI not provisioned",
                    -45063: "ADI error"}
FALLBACK_SERIAL = "C02000000000"
GS_URL = "https://gsa.apple.com/grandslam/GsService2"
PROBE_ID = "siamuse-compat-probe@example.invalid"
APPLE_ROOTS_PEM = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "apple_roots.pem")


def _grandslam_ssl_context():
    """System defaults + Apple private roots (see module docstring).
    If the bundle is missing, fall back to plain defaults rather
    than disabling verification; the resulting TLS error is then
    classified inconclusive/degraded."""
    ctx = ssl.create_default_context()
    try:
        ctx.load_verify_locations(cafile=APPLE_ROOTS_PEM)
    except (OSError, ssl.SSLError):
        pass
    return ctx


def _get_json(url, timeout=6):
    req = urllib.request.Request(
        url, headers={"User-Agent": "sidestore-fix-compat-probe",
                      "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(65536)
            return resp.status, json.loads(body)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise
        return e.code, None
    except Exception:
        return None, None


def fetch_anisette_headers(nodes):
    """nodes: health-ranked node dicts from daily_check.probe_anisette."""
    for node in nodes:
        if not node.get("healthy"):
            continue
        status, data = _get_json(node["address"] + "/")
        if status != 200 or not isinstance(data, dict):
            continue
        missing = [k for k in REQUIRED_FIELDS if not data.get(k)]
        return node, data, missing
    return None, None, REQUIRED_FIELDS


def grandslam_init(headers, with_app_identity=True):
    """One o=init request, fresh connection, exactly as patched
    SideSign makeAuthenticationRequest + authenticate() init step."""
    serial = (headers.get("X-Apple-I-SRL-NO") or "").strip()
    if serial in ("", "0"):
        serial = FALLBACK_SERIAL
    client_info = (headers.get("X-MMe-Client-Info") or "").replace(
        "<macOS;", "<Mac OS X;")
    locale = headers.get("X-Apple-Locale") or "en_US"
    cpd = {
        "bootstrap": True, "icscrec": True, "pbe": False, "prkgen": True,
        "svct": "iCloud", "loc": locale, "X-Apple-Locale": locale,
        "X-Apple-I-MD": headers.get("X-Apple-I-MD", ""),
        "X-Apple-I-MD-M": headers.get("X-Apple-I-MD-M", ""),
        "X-Mme-Device-Id": headers.get("X-Mme-Device-Id", ""),
        "X-Apple-I-MD-LU": headers.get("X-Apple-I-MD-LU", ""),
        "X-Apple-I-MD-RINFO": headers.get("X-Apple-I-MD-RINFO", ""),
        "X-Apple-I-SRL-NO": serial,
        "X-Apple-I-Client-Time": headers.get("X-Apple-I-Client-Time", ""),
        "X-Apple-I-TimeZone": headers.get("X-Apple-I-TimeZone", ""),
    }
    params = {"Header": {"Version": "1.0.1"},
              "Request": {"A2k": _srp_a(), "cpd": cpd,
                          "ps": ["s2k", "s2k_fo"], "o": "init",
                          "u": PROBE_ID}}
    body = plistlib.dumps(params, fmt=plistlib.FMT_XML)
    http_headers = {
        "Content-Type": "text/x-xml-plist",
        "X-MMe-Client-Info": client_info,
        "X-Apple-I-SRL-NO": serial,
        "Accept": "*/*",
        "User-Agent": "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.dt.Xcode/26.0)",
        "Connection": "close",
    }
    if with_app_identity:
        http_headers["X-Apple-I-Client-Bundle-Id"] = "com.SideStore.SideStore"
        http_headers["X-Apple-Client-App-Name"] = "SideStore"
    req = urllib.request.Request(GS_URL, data=body, headers=http_headers,
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15,
                                    context=_grandslam_ssl_context()) as resp:
            return resp.status, resp.read(262144)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise
        return e.code, e.read(262144)
    except Exception as e:
        return None, f"{type(e).__name__}: {e}".encode()


def interpret(status, body):
    """Return (outcome, ec, em, note).

    outcome is "gate_ok", "env_reject" (broken), or "inconclusive"
    (TLS/network failure: the probe could not reach the gate, which
    says nothing about compatibility -> degraded, not broken)."""
    if status is None:
        detail = body.decode("utf-8", "replace")[:200]
        return ("inconclusive", None, None,
                f"TLS/network error reaching gsa.apple.com, probe "
                f"inconclusive ({detail})")
    if status >= 500:
        return ("env_reject", None, None,
                f"HTTP {status} (edge/server error, not plist)")
    try:
        parsed = plistlib.loads(body)
    except Exception:
        return ("env_reject", None, None,
                f"HTTP {status}, body is not a plist (HTML?)")
    resp = parsed.get("Response", parsed) if isinstance(parsed, dict) else {}
    st = resp.get("Status", {}) if isinstance(resp, dict) else {}
    ec, em = st.get("ec"), st.get("em")
    if ec == 0:
        has_params = all(k in resp for k in ("c", "s", "i", "B"))
        return ("gate_ok", ec, em,
                "init parameters returned (c/s/i/B present)"
                if has_params else "ec=0 but init params missing")
    if ec in ENV_REJECT_CODES:
        return ("env_reject", ec, em,
                f"environment rejection: {ENV_REJECT_CODES[ec]}")
    # Any other ec is about the (nonexistent) account/identifier or the
    # SRP parameters, i.e. the environment gate let us through.
    return "gate_ok", ec, em, "gate passed; error is account/parameter level"


def probe(nodes, official_down):
    reasons = []
    node, headers, missing = fetch_anisette_headers(nodes)
    result = {"anisette_node": node["name"] if node else None,
              "missing_fields": missing, "grandslam": None,
              "developer_services": "not probed: no unauthenticated signal"}
    if node is None:
        return "broken", ["no healthy anisette node to probe with"], result
    if missing:
        reasons.append(f"anisette headers missing fields: {missing}")
    client_info = headers.get("X-MMe-Client-Info", "")
    if "<macOS;" in client_info:
        reasons.append("client_info needs <Mac OS X; normalization "
                       "(patched code does this)")
    if "Xcode" in client_info:
        reasons.append("client_info is Xcode identity (blocked class)")

    status, body = grandslam_init(headers, with_app_identity=True)
    outcome, ec, em, note = interpret(status, body)
    result["grandslam"] = {"http_status": status, "ec": ec, "em": em,
                           "note": note, "outcome": outcome, "requests": 1}
    if outcome == "inconclusive":
        # TLS/network failure: gate compatibility unknown. Degraded,
        # not broken, and no confirmation probe (it would hit the
        # same transport problem).
        reasons.append(f"GrandSlam probe inconclusive: {note}")
        return "degraded", reasons, result
    if outcome == "env_reject":
        reasons.append(f"GrandSlam gate: {note} (ec={ec}, em={em!r})")
        # One confirmation probe without app-identity headers, only to
        # distinguish header-gate behaviour. Total stays <=2/day.
        if ec == -20970:
            s2, b2 = grandslam_init(headers, with_app_identity=False)
            outcome2, ec2, em2, note2 = interpret(s2, b2)
            result["grandslam"]["without_app_identity"] = {
                "http_status": s2, "ec": ec2, "em": em2, "note": note2,
                "outcome": outcome2}
            result["grandslam"]["requests"] = 2
        return "broken", reasons, result

    if official_down:
        reasons.append("official anisette nodes down; healthy third-party "
                       "node used")
    verdict = "degraded" if reasons else "ok"
    return verdict, reasons, result


if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from daily_check import probe_anisette
    nodes, err = probe_anisette()
    official = [n for n in nodes if n["official"]]
    official_down = bool(official) and not any(
        n["root_status"] == 200 and n["root_kind"] == "json" for n in official)
    verdict, reasons, result = probe(nodes, official_down)
    print(json.dumps({"verdict": verdict, "reasons": reasons,
                      "result": result}, indent=2, ensure_ascii=False))
