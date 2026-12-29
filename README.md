# sidestore-fix (build repo)

Minimal repeatable build for a locally patched SideStore, plus a daily
environment check.

**Ruler model:** upstream stable releases are the 1cm marks; our patch
is the 1mm ticks between. The base is the latest upstream stable
release, our fix is a temporary patch on top. When upstream releases a
new stable, the patched build is overwritten by it: merged fix parts
are dropped from the patch, only still-needed parts are re-applied.
When Apple/anisette breaks things again, a fresh patch goes on the
then-current stable.

## Files

- `sidesign-grandslam-fix.patch` — fix for the 2026-12-25 Apple
  GrandSlam sign-in breakage (`-20970` / `-29004` / HTTP 503), the
  bare-3840 anisette parse failure, stale-identity recovery
  (bounded fresh provisioning), anisette server health ranking,
  and the signed hot-patch engine (below), applied to SideStore's
  SideSign submodule (13 files). Recovery lives in
  SideSign only; the app layer already persists the returned fresh
  adi blob, so no app-layer patch is needed.
  Current patch base: upstream main / SideSign `752d1ef`. It may not
  apply to an older stable tag; the build fails loudly in that case
  (`git apply --check`) rather than silently shipping unpatched.
- `.github/workflows/build-ipa.yml` — clones upstream SideStore
  (main HEAD by default; optional `upstream_ref` input for a stable
  tag), applies the patch, runs SideSign tests, builds the unsigned
  IPA (`make build fakesign ipa` on the `xcode-27` runner, Xcode
  27.2, same as upstream CI), uploads it as an Actions artifact.
  Trigger manually, by pushing a patch/workflow change, or from
  daily-check when a new stable tag appears.
- `.github/workflows/daily-check.yml` + `scripts/daily_check.py` +
  `scripts/compat_probe.py` — daily 09:00 JST (00:00 UTC) on a Linux
  runner. **Primary signal is a direct compatibility probe**, not
  waiting for issues: healthiest anisette node (shared identity, v1
  root GET, no provisioning) + one GrandSlam `o=init` request with a
  nonexistent identifier, exactly as patched SideSign sends it (app
  identity headers, serial fallback, `<Mac OS X;` normalization).
  Environment rejections (`-20970`/`-29004`/`-45061`/`-45063`, HTTP
  5xx/HTML) mean broken; account-level errors or returned init
  parameters mean the gate passed; a TLS/network failure means the
  probe was inconclusive (`degraded`, not broken). TLS note:
  `gsa.apple.com` chains to an Apple private root that macOS/iOS
  trust natively but Ubuntu's CA bundle does not (first Actions run:
  `http_status=None`, SSL verification error, false `broken`), so
  `scripts/apple_roots.pem` bundles Apple's private roots and the
  probe loads them in addition to the system defaults for the
  GrandSlam request only — verification and hostname checking stay
  on, never disabled. Roots fetched 2026-12-29 from Apple's official
  https://www.apple.com/certificateauthority/ page: Apple Root CA
  (`AppleIncRootCertificate.cer`, SHA-256
  `B0:B1:73:0E:CB:C7:FF:45:05:14:2C:49:F1:29:5E:6E:DA:6B:CA:ED:7E:2C:68:C5:BE:91:B5:A1:10:01:F0:24`),
  Apple Root CA - G2 (`AppleRootCA-G2.cer`, SHA-256
  `C2:B9:B0:42:DD:57:83:0E:7D:11:7D:AC:55:AC:8A:E1:94:07:D3:8E:41:D8:8F:32:15:BC:3A:89:04:44:A0:50`),
  Apple Root CA - G3 (`AppleRootCA-G3.cer`, SHA-256
  `63:34:3A:BF:B8:9A:6A:03:EB:B5:7E:9B:3F:5F:A7:BE:7C:4F:5C:75:6F:30:17:B3:A8:C4:88:C3:65:3E:91:79`,
  matching Apple's published G3 fingerprint). The macOS harness
  needs none of this; the system trust store already has the roots.
  Verdict `ok`/`degraded`/`broken`
  lands in `state.json`; the alert issue opens/updates on
  broken/degraded and closes on recovery. This proves
  environment-gate compatibility, not full login. Developer
  services are not probed: no meaningful unauthenticated signal.
  Secondary signals: new upstream stable tag (vs `state.json`),
  anisette node health (`servers.sidestore.io` list, `/` +
  `/v3/client_info`, JSON vs HTML, current akd identity), and auth
  error-code counts in issues from the last 48h across
  SideStore/iLoader/SideInstaller/AltStore.
  Commits `state.json` + `daily-report.md` back when changed
  (`[skip ci]`), dispatches the build against the new stable tag
  when the 1cm mark moves, and opens/updates one
  `daily-check-alert` issue when signals cross thresholds (all
  official anisette nodes down, no healthy node, error-code spike).
- `.github/workflows/macos-check.yml` + `harness/` — daily 09:20 JST
  on the `xcode-27` runner: clone upstream, apply patch, `swift test`
  (regression signal), then run the CompatProbe Swift harness, which
  performs the GrandSlam `o=init` step through the **actual patched
  SideSign code** (`DeveloperPortal.sendAuthenticationRequest`, public
  via `public extension DeveloperPortal`) rather than the Python
  re-implementation. Anisette headers come from the patched
  `RemoteAnisetteDataProvider` v1 shared-identity path (no
  provisioning, no identity burning). Exactly one GrandSlam request,
  nonexistent identifier, no credentials, no complete/apptokens.
  Only the `cpd` dictionary + dummy A2k replicate `authenticate()`'s
  init step; request construction (app-identity headers, serial
  fallback, `<Mac OS X;` normalization), ephemeral session, HTTP
  status check and plist/ec parsing are the shipped code. Verdict
  lands in `state.json` under `macos` and in the job summary;
  broken/degraded comments on the same `daily-check-alert` issue
  (recovery/close stays with the Linux check to avoid flapping).
  Weekly (Mon 09:40 JST) or `full_build` dispatch: full IPA build +
  `scripts/ipa_check.sh` structural verification (zip integrity,
  `Payload/*.app`, Info.plist parse, bundle id/version, executable,
  `codesign -dv`, entitlements). Public-repo macOS minutes are free,
  but a full archive is ~10–20 min for a signal that only changes
  with upstream/patch, so daily is test+probe only; upstream-change
  builds are already dispatched by daily-check. Simulator launch
  tests are opt-in best-effort only (`sim_tests` input): upstream's
  destination (`iPhone 17 Pro, OS=26.0`) may not exist on the runner,
  boot is flaky, and SideStore's real paths (pairing, LocalDevVPN,
  minimuxer) do not exist in the simulator, so it proves little.
- `state.json` — base tag, last seen stable tag, patch status
  (`applied` / dropped), last check, anisette + error-count snapshot,
  macOS real-code probe verdict under `macos`.
- `hotpatch/patch.json` + `patch.json.sig` + `public-key.txt`,
  `scripts/sign_hotpatch.py`, `.github/workflows/validate-hotpatch.yml`
  — the GitHub hot-patch channel (below).

## Hot patch (fix without reinstalling)

The patched SideSign embeds a hot-patch engine. At login/refresh it
fetches `hotpatch/patch.json` from this repo (raw.githubusercontent,
ETag-cached, 2.5s timeout, fail-open) and applies declarative JSON
rules: GrandSlam header add/override/remove, client-info
replacements, serial fallback/override, cpd key overrides, anisette
server list, stale-identity signals, per-error-code init retry
rules, and the per-request-session flag. That covers the known
breakage classes (`-20970`, `-29004`, client-info 503, dead
anisette nodes/3840, `-45061`) without reinstalling the app —
critical once the profile has expired and login itself is broken.
It cannot fix SRP/crypto/2FA protocol changes or the
install/refresh path (minimuxer/LocalDevVPN/pairing); those still
need an app update.

v1 is declarative JSON only, no JavaScript hooks: JavaScriptCore
cannot reliably interrupt a running script, so a buggy hook could
hang login. `schemaVersion` leaves room to add a bounded
interpreter later via a normal app update.

### Publishing a hot patch

1. Edit `hotpatch/patch.json`: bump `version` (monotonic — apps
   reject downgrades/replays; to revert content, publish the
   reverted content under a new higher version), set `issuedAt` /
   `expiresAt` (90 days is the norm; expired patches stop applying
   and the app falls back to built-in defaults).
2. Sign locally — never in Actions, never with a key in the repo:
   `python3 scripts/sign_hotpatch.py --sign --key <path-to-private-key>`
   (or set `HOTPATCH_SIGNING_KEY`). The script validates the schema
   mirror, refuses keys inside the repo, writes `patch.json.sig`,
   and self-verifies against `hotpatch/public-key.txt`.
3. Push `hotpatch/patch.json` + `patch.json.sig`. CI
   (`validate-hotpatch.yml`) re-checks schema, signature, expiry
   and version monotonicity in public, and alerts on failure.
4. Devices pick it up at the next login/refresh (≤60s throttle +
   raw CDN cache of a few minutes). If the new patch fails Apple's
   environment gate (`-20970`/`-29004`/`-45061`/`-45063`), the app
   rolls back to the last-known-good patch automatically and will
   not re-apply that version; publish a fixed higher version.

Renew before expiry even if nothing changed (same rules, new
version/dates, re-sign), or devices quietly revert to built-in
defaults. The signing script warns when <14 days remain.

### Hot-patch security

Threat model and mitigations:

1. **GitHub account/repo compromise** → attacker pushes a malicious
   `patch.json`. Mitigation: Ed25519 signature; the private key
   exists only on the maintainer's machine (chmod 600, outside the
   repo, `.gitignore` safety net, signing script refuses in-repo
   keys). It is never in the repo or Actions secrets, so repo
   compromise alone cannot forge a patch the app accepts.
2. **MITM / DNS hijack** of raw.githubusercontent.com → TLS plus
   the signature; the signature is the real defense, TLS is
   transport hygiene.
3. **Replay/downgrade** of an old signed patch → monotonic version
   recorded in the app container (`SideSignHotPatch/meta.json`);
   versions ≤ highest seen are rejected except the exact patch
   already held. The only rollback is to the locally recorded
   last-known-good. `issuedAt`/`expiresAt` bound validity (≤1 year,
   90 days in practice); expired patches fail open to defaults
   instead of pinning stale rules forever.
4. **Credential exfiltration** → rules never receive the password,
   tokens, adi_pb or Apple ID; they only transform header
   names/values, non-secret cpd keys, the server list and
   error-code handling. Endpoint URLs are compile-time constants,
   never patch-configurable, so authentication cannot be
   redirected. Header rules are allowlisted (`X-Apple-*` plus
   User-Agent/Accept-Language/X-Xcode-Version/X-MMe-Client-Info);
   Authorization, Cookie, Host, Content-*, Connection,
   X-Apple-Identity-Token and the anisette identity headers are
   forbidden, values are length-capped and CR/LF/control-free
   (no header injection). cpd identity keys are denylisted. There
   is no JS, hence no script network/file access at all.
5. **DoS/hang** → 256KB size cap, 2.5s fetch timeouts, count/length
   caps on every rule list, parse/validation failure = fail-open
   to previous patch/defaults. Login never blocks on GitHub.
6. **Key compromise/loss** → rotation requires an app update with
   a new embedded public key; that is unavoidable for a trust
   root. Keep one offline backup of the private key. If it is
   lost, hot patching stops (built-in defaults keep working) until
   an app update ships a new key. If it is compromised, ship an
   app update with a new key; until then the allowlist/denylist
   limits a forged patch to breaking authentication, not stealing
   credentials.
7. **Transparency** → `patch.json` is public, its full history is
   in git, and CI validates schema+signature on every push and
   alerts on invalid patches.
8. **Anisette server list** → https URLs only, ≤20, no embedded
   credentials. An anisette server sees identity headers
   (machine ID, one-time password, device ID, serial, client-info)
   and can refuse or return garbage (login fails; health ranking
   and failover move on), but it never sees the Apple ID password
   or auth tokens, which go only to Apple's GrandSlam endpoint.

## Actions vs agent

Actions handles detection, state recording, rebuild triggering and
the alert issue. The macOS checks prove: patched code compiles and
its tests pass, the real request-construction/send/parse path passes
Apple's environment gate today, and the IPA is structurally sound.
They still cannot prove login on a real device, provisioning with a
real account, certificate/profile issuance, or LocalDevVPN/minimuxer
refresh on hardware. Actions also cannot diagnose a new breakage,
write/rebase the patch (deciding which parts upstream merged), or
notify the user — the agent's daily cron reads the alert issue/state,
does that work, updates the patch and `state.json`
(`base_tag`, `patch_status`), and reports to the user.

Nothing is released or published; the IPA is an Actions artifact only.
