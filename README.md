# sidestore-fix (build repo)

Minimal repeatable build for a locally patched SideStore.

- `sidesign-grandslam-fix.patch` — fix for the 2026-12-25 Apple
  GrandSlam sign-in breakage (`-20970` / `-29004` / HTTP 503), the
  bare-3840 anisette parse failure, stale-identity recovery
  (bounded fresh provisioning), and anisette server health ranking,
  applied to SideStore's SideSign submodule. Recovery lives in
  SideSign only; the app layer already persists the returned fresh
  adi blob, so no app-layer patch is needed.
- `.github/workflows/build-ipa.yml` — clones upstream SideStore,
  applies the patch, runs SideSign tests, builds the unsigned IPA
  (`make build fakesign ipa` on the `xcode-27` runner, Xcode 27.2,
  same as upstream CI), uploads it as an Actions artifact.

Trigger manually (workflow_dispatch) or by pushing a change to the
patch/workflow. Nothing is released or published.
