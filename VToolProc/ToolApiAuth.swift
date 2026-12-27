import CryptoKit
import Foundation

enum ToolApiAuth {
    static func signedGETHeaders(pathWithQuery: String, method: String = "GET") -> [String: String] {
        _ = pathWithQuery
        _ = method
        return [
            "User-Agent": BuildInfo.toolApiUserAgent,
        ]
    }
}

/// Offline USB authorization verified against PC tool HMAC-SHA256 token (no Wi-Fi / server call from iPhone).
enum OfflineToolAuth {
    struct UsbAuthToken: Codable {
        let serial: String
        let udid: String?
        let ts: Int64
        let sig: String
    }

    // XOR-masked shared key ("VToolOfflineUSBAuth_2026_LostMode") with mask 0x5A
    private static let maskedKey: [UInt8] = [
        0x0C, 0x0E, 0x35, 0x35, 0x36, 0x15, 0x3C, 0x3C,
        0x36, 0x33, 0x34, 0x3F, 0x0F, 0x09, 0x18, 0x1B,
        0x2F, 0x2E, 0x32, 0x05, 0x68, 0x6A, 0x68, 0x6C,
        0x05, 0x16, 0x35, 0x29, 0x2E, 0x17, 0x35, 0x3E, 0x3F
    ]

    private static var hmacKey: SymmetricKey {
        let raw = maskedKey.map { $0 ^ 0x5A }
        return SymmetricKey(data: Data(raw))
    }

    static func normalize(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased()
            .filter { $0.isLetter || $0.isNumber || $0 == "-" }
    }

    private static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.lowercased().utf8)
        let bb = Array(b.lowercased().utf8)
        guard ab.count == bb.count, !ab.isEmpty else { return false }
        var diff: UInt8 = 0
        for i in 0..<ab.count {
            diff |= ab[i] ^ bb[i]
        }
        return diff == 0
    }

    private static func computeHexHmac(message: String) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: hmacKey)
        return mac.map { String(format: "%02x", $0) }.joined()
    }

    static func verifyToken(serial: String, udid: String?, ts: Int64, sig: String) -> Bool {
        let sn = normalize(serial)
        guard sn.count >= 6, sn.count <= 32, ts > 1_700_000_000 else { return false }
        let u = (udid ?? "*").trimmingCharacters(in: .whitespacesAndNewlines)
        let udidPart = u.isEmpty ? "*" : u
        let expected = computeHexHmac(message: "\(sn)|\(udidPart)|\(ts)")
        return constantTimeEqual(sig, expected)
    }

    /// Checks Info.plist `VToolOfflineAuth` ("SERIAL|TS|SIG") or `Documents/usb_auth.json` pushed by PC tool.
    static func isAuthorizedOffline(expectedSerial: String?, docsURL: URL?) -> (ok: Bool, serial: String?) {
        let normExpected = expectedSerial.map(normalize) ?? ""

        // 1. Check Info.plist VToolOfflineAuth injected by PC tool during signing
        if let plistAuth = Bundle.main.object(forInfoDictionaryKey: "VToolOfflineAuth") as? String {
            let parts = plistAuth.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "|", omittingEmptySubsequences: false)
            if parts.count == 3,
               let ts = Int64(parts[1]) {
                let tokSn = normalize(String(parts[0]))
                let sig = String(parts[2])
                if (normExpected.isEmpty || tokSn == normExpected),
                   verifyToken(serial: tokSn, udid: "*", ts: ts, sig: sig) {
                    return (true, tokSn)
                }
            }
        }

        // 2. Check Documents/usb_auth.json pushed over USB by PC tool
        if let docs = docsURL {
            let authUrl = docs.appendingPathComponent("usb_auth.json")
            if let data = try? Data(contentsOf: authUrl),
               let tok = try? JSONDecoder().decode(UsbAuthToken.self, from: data) {
                let tokSn = normalize(tok.serial)
                if (normExpected.isEmpty || tokSn == normExpected),
                   verifyToken(serial: tokSn, udid: tok.udid, ts: tok.ts, sig: tok.sig) {
                    return (true, tokSn)
                }
            }
        }

        return (false, nil)
    }
}
