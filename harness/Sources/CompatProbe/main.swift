// CompatProbe: daily macOS compatibility check through the REAL
// patched SideSign code path (not a re-implementation).
//
// Exercised, in order:
//   1. AnisetteDataManager.fetchServerList  (patched server-list parse)
//   2. RemoteAnisetteDataProvider.getAnisetteHeaders with an empty
//      adi_pb -> legacy v1 shared-identity root GET only. No
//      provisioning, no identity burning, no stale-identity recovery
//      (that needs a stored blob, which a probe must not create).
//      This is the patched code that used to surface bare 3840.
//   3. AnisetteDataManager.validateAndCreateAnisetteData(from:)
//      on the v1 root dictionary (the provider returns only
//      OTP/machineID, so the harness re-reads the root JSON for the
//      remaining fields and cross-checks the machine ID).
//   4. DeveloperPortal.sendAuthenticationRequest with o=init
//      parameters for a nonexistent identifier. This runs the patched
//      makeAuthenticationRequest (app-identity headers, serial
//      fallback, <Mac OS X; normalization), the per-request ephemeral
//      session, the HTTP-status check and the plist/ec parsing.
//      sendAuthenticationRequest is public because it sits in
//      `public extension DeveloperPortal` in Authentication.swift.
//
// NOT exercised: SRP complete, apptokens, 2FA, provisioning a fresh
// identity, developer-services calls, anything needing real
// credentials. The cpd dictionary and dummy A2k below replicate
// authenticate()'s init step (the only replicated part, ~15 lines);
// everything from request construction onward is the shipped code.
//
// Budget: exactly 1 GrandSlam request. No retry. Exit 0 = gate ok or
// degraded, 2 = broken. Result JSON is printed and, if a path is
// given as argv[1], also written there.

import Foundation
import SideSign

let envRejectCodes: [Int: String] = [
    -20970: "client app identity rejected",
    -29004: "environment/serial mismatch",
    -45061: "ADI not provisioned",
    -45063: "ADI error",
]
let probeID = "siamuse-compat-probe@example.invalid"
let serverListURL = URL(string: "https://servers.sidestore.io/servers.json")!

nonisolated(unsafe) var result: [String: Any] = ["probe": "macos-real-code", "grandslam_requests": 0]
nonisolated(unsafe) var reasons: [String] = []
nonisolated(unsafe) var verdict = "ok"

func emitAndExit(_ code: Int32) -> Never {
    result["verdict"] = verdict
    result["reasons"] = reasons
    result["checked_at"] = ISO8601DateFormatter().string(from: Date())
    let data = (try? JSONSerialization.data(
        withJSONObject: result, options: [.prettyPrinted, .sortedKeys])) ?? Data()
    let text = String(data: data, encoding: .utf8) ?? "{}"
    print(text)
    if CommandLine.arguments.count > 1 {
        try? text.write(toFile: CommandLine.arguments[1],
                        atomically: true, encoding: .utf8)
    }
    exit(code)
}

func rootDictionary(_ serverURL: URL) async -> [String: String]? {
    var request = URLRequest(url: serverURL)
    request.cachePolicy = .reloadIgnoringLocalCacheData
    request.timeoutInterval = 10
    guard let (data, response) = try? await URLSession.shared.data(for: request),
          (response as? HTTPURLResponse)?.statusCode == 200,
          let json = try? JSONSerialization.jsonObject(with: data) as? [String: String]
    else { return nil }
    return normalizedAnisetteDictionary(json)
}

// Real v1 root JSON (verified 2026-12-30 against ani.sidestore.io and
// mac-ani.jkcoxson.com) uses "X-MMe-Client-Info" and carries no
// User-Agent, while validateAndCreateAnisetteData requires
// "X-Mme-Client-Info" and "User-Agent" (AnisetteKit header constants).
// The app path never feeds raw v1 JSON to the validator (AnisetteKit
// maps fields itself), so normalize here in the harness only:
// case-insensitive key match against the required set, plus the same
// default User-Agent SideSign uses when building AnisetteData.
func normalizedAnisetteDictionary(_ json: [String: String]) -> [String: String] {
    let requiredKeys = [
        Constants.Anisette.Headers.machineID,
        Constants.Anisette.Headers.oneTimePassword,
        Constants.Anisette.Headers.localUserID,
        Constants.Anisette.Headers.routingInfo,
        Constants.Anisette.Headers.deviceID,
        Constants.Anisette.Headers.serialNumber,
        Constants.Anisette.Headers.clientInfo,
        Constants.Anisette.Headers.userAgent,
        Constants.Anisette.Headers.clientTime,
        Constants.Anisette.Headers.locale,
        Constants.Anisette.Headers.timeZone,
    ]
    var dict = json
    for key in requiredKeys where dict[key] == nil {
        if let match = json.first(where: {
            $0.key.caseInsensitiveCompare(key) == .orderedSame
        }) {
            dict[key] = match.value
        }
    }
    if dict[Constants.Anisette.Headers.userAgent] == nil {
        dict[Constants.Anisette.Headers.userAgent] =
            Constants.Anisette.defaultUserAgent
    }
    return dict
}

// 1+2+3: find a usable anisette identity through patched code.
// Prefer a current akd identity; fall back to the first that works.
// Shared-identity v1 GETs are cheap and burn nothing.
let manager = AnisetteDataManager()
let serverData: AnisetteServerData
do {
    serverData = try await manager.fetchServerList(from: serverListURL)
} catch {
    verdict = "broken"
    reasons.append("fetchServerList failed: \(error.localizedDescription)")
    emitAndExit(2)
}

var attempts: [[String: Any]] = []
var chosen: (server: String, data: AnisetteData)? = nil
var fallback: (server: String, data: AnisetteData)? = nil

// "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> ..." and
// "<Mac15,7> <macOS;27.0;26A5378j> ..." both contain com.apple.akd,
// so akd alone does not mean current: the official nodes came back
// 2026-12-30 with a 10.12.6 identity and GrandSlam rejected it
// (-20970) before the harness ever reached jkcoxson's 27.0 one.
// Rank by the OS version inside client_info instead.
func clientInfoVersion(_ clientInfo: String) -> [Int] {
    for marker in ["<Mac OS X;", "<macOS;"] {
        if let range = clientInfo.range(of: marker) {
            let rest = clientInfo[range.upperBound...]
            let version = rest.prefix(while: { $0 != ";" })
            return version.split(separator: ".").map { Int($0) ?? 0 }
        }
    }
    return []
}
func isNewer(_ a: AnisetteData, than b: AnisetteData?) -> Bool {
    guard let b else { return true }
    let va = clientInfoVersion(a.clientInfo)
    let vb = clientInfoVersion(b.clientInfo)
    for i in 0..<max(va.count, vb.count) {
        let x = i < va.count ? va[i] : 0
        let y = i < vb.count ? vb[i] : 0
        if x != y { return x > y }
    }
    return false
}

for item in serverData.servers.prefix(16) {
    guard let url = URL(string: item.address) else { continue }
    let provider = RemoteAnisetteDataProvider(serverURL: url)
    do {
        let response = try await provider.getAnisetteHeaders(
            libDir: "", provisioningDir: "",
            identifier: [UInt8](repeating: 0, count: 16), adiPb: [])
        guard let dict = await rootDictionary(url) else {
            attempts.append(["server": item.address, "ok": false,
                             "error": "provider ok but root re-read failed"])
            continue
        }
        let data = try AnisetteDataManager.validateAndCreateAnisetteData(from: dict)
        guard data.machineID == response.machineID else {
            attempts.append(["server": item.address, "ok": false,
                             "error": "machineID mismatch provider vs root"])
            continue
        }
        attempts.append(["server": item.address, "ok": true,
                         "client_info": data.clientInfo])
        if isNewer(data, than: fallback?.data) {
            fallback = (item.address, data)
        }
        if data.clientInfo.contains("com.apple.akd"),
           isNewer(data, than: chosen?.data) {
            chosen = (item.address, data)
        }
    } catch {
        attempts.append(["server": item.address, "ok": false,
                         "error": error.localizedDescription])
    }
}
result["anisette_attempts"] = attempts

guard let pick = chosen ?? fallback else {
    verdict = "broken"
    reasons.append("no anisette server produced usable shared-identity headers")
    emitAndExit(2)
}
result["anisette_server"] = pick.server
result["client_info"] = pick.data.clientInfo
if chosen == nil {
    verdict = "degraded"
    reasons.append("no current akd identity available; used \(pick.server)")
}
if (clientInfoVersion(pick.data.clientInfo).first ?? 0) < 14 {
    if verdict == "ok" { verdict = "degraded" }
    reasons.append("newest available identity is old: \(pick.data.clientInfo)")
}
if pick.data.clientInfo.contains("<macOS;") {
    if verdict == "ok" { verdict = "degraded" }
    reasons.append("client_info needs <Mac OS X; normalization (patched code does this)")
}

// 4: one GrandSlam o=init through the patched send path.
// cpd replicates authenticate()'s init dictionary; A2k is a dummy
// 256-byte SRP-format value (probe never completes SRP).
let anisette = pick.data
let portal = DeveloperPortal()
let serial = anisette.serialNumber.trimmingCharacters(in: .whitespacesAndNewlines)
let clientDictionary: [String: any Sendable] = [
    "bootstrap": true,
    "icscrec": true,
    "pbe": false,
    "prkgen": true,
    "svct": portal.customHeaders.grandSlam.service,
    // authenticate() names the client app inside cpd too (capp);
    // header-only naming still got -20970 (daily-check 2026-12-29).
    "capp": portal.customHeaders.grandSlam.clientAppName,
    "loc": anisette.locale,
    "X-Apple-Locale": anisette.locale,
    "X-Apple-I-MD": anisette.oneTimePassword,
    "X-Apple-I-MD-M": anisette.machineID,
    "X-Mme-Device-Id": anisette.deviceID,
    "X-Apple-I-MD-LU": anisette.localUserID,
    "X-Apple-I-MD-RINFO": anisette.routingInfo,
    // authenticate() substitutes the fallback serial here; the
    // header copy is resolved inside makeAuthenticationRequest.
    "X-Apple-I-SRL-NO": (serial.isEmpty || serial == "0") ? "C02000000000" : serial,
    "X-Apple-I-Client-Time": anisette.clientTime,
    "X-Apple-I-TimeZone": anisette.timeZone,
]
var a2k = Data([0x11])
a2k.append(Data((0..<255).map { _ in UInt8.random(in: 0...255) }))
let initParameters: [String: any Sendable] = [
    "A2k": a2k,
    "cpd": clientDictionary,
    "ps": ["s2k", "s2k_fo"],
    "o": "init",
    "u": probeID,
]

result["grandslam_requests"] = 1
do {
    let response = try await portal.sendAuthenticationRequest(
        parameters: initParameters, anisetteData: anisette)
    let hasParams = ["c", "s", "i", "B"].allSatisfy { response[$0] != nil }
    result["grandslam"] = ["ec": 0, "init_params_present": hasParams,
                           "note": "init parameters returned; gate passed"]
    if !hasParams {
        verdict = "degraded"
        reasons.append("ec=0 but init params c/s/i/B missing")
    }
    emitAndExit(0)
} catch let error as ServerError {
    switch error {
    case .underlyingError(let code, let message):
        result["grandslam"] = ["ec": code, "em": message]
        if let label = envRejectCodes[code] {
            verdict = "broken"
            reasons.append("GrandSlam environment rejection \(code): \(label) (\(message))")
            emitAndExit(2)
        }
        // Account/parameter-level error for a nonexistent identifier:
        // the environment gate let the patched request through.
        result["grandslam_note"] = "gate passed; error is account/parameter level"
        emitAndExit(0)
    case .badServerResponse(let reason, _):
        result["grandslam"] = ["error": reason]
        verdict = "broken"
        reasons.append("GrandSlam bad response: \(reason)")
        emitAndExit(2)
    default:
        result["grandslam"] = ["error": error.localizedDescription]
        verdict = "broken"
        reasons.append("GrandSlam server error: \(error.localizedDescription)")
        emitAndExit(2)
    }
} catch {
    // Network-level failure (incl. connection reset): inconclusive
    // about the gate, but a signal worth surfacing as degraded.
    result["grandslam"] = ["error": error.localizedDescription]
    if verdict == "ok" { verdict = "degraded" }
    reasons.append("GrandSlam unreachable: \(error.localizedDescription)")
    emitAndExit(0)
}
