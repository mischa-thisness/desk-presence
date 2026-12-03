import Foundation
import CryptoKit

enum DPProtocol {
    static let serviceUUIDString = "FD43"
    static let companyID: UInt16 = 0x4D47
    /// Legacy frames: node_id and flags in cleartext. Still accepted from senders that are not updated yet.
    static let versionV1: UInt8 = 0x01
    /// Current frames: node_id and flags encrypted under a per-frame keystream (PROTOCOL.md).
    static let versionV2: UInt8 = 0x02
    /// Version every sender emits.
    static let version: UInt8 = versionV2
    static let nodePixel: UInt8 = 0x01
    static let nodeMac: UInt8 = 0x02
    static let nodeWindows: UInt8 = 0x03

    static let flagWirelessDocked: UInt8 = 0x01
    static let flagDeviceUnlocked: UInt8 = 0x02
    static let flagScreenOn: UInt8 = 0x04
    static let flagRawWireless: UInt8 = 0x08
    static let flagSleepMode: UInt8 = 0x10

    static let payloadLen = 15

    /// Receivers accept |bucket - now_bucket| <= 1, so a captured advert stays valid for at most ~60 s
    /// (30-60 s depending on where in its bucket it was recorded) and phone/desk clocks may differ by up to ~30 s.
    static let receiverMaxBucketSkew: Int64 = 1

    struct DecodedPacket {
        let nodeId: UInt8
        let flags: UInt8
        let bucket: UInt32
        let version: UInt8
    }

    static func isSupportedVersion(_ v: UInt8) -> Bool { v == versionV1 || v == versionV2 }

    static func hexToData(_ hex: String) -> Data? {
        let clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count == 64 else { return nil }
        var out = Data(capacity: 32)
        var idx = clean.startIndex
        for _ in 0..<32 {
            let next = clean.index(idx, offsetBy: 2)
            guard let b = UInt8(clean[idx..<next], radix: 16) else { return nil }
            out.append(b)
            idx = next
        }
        return out
    }

    /// Latest epoch second whose 30 s bucket still fits the 4-byte wire field.
    static let maxBucketEpochSec: Int64 = Int64(UInt32.max) * 30 + 29

    /// Clamps to 0...UInt32.max instead of trapping, so a caller-supplied time can never crash the daemon.
    static func currentBucket(epochSec: Int64 = Int64(Date().timeIntervalSince1970)) -> UInt32 {
        UInt32(clamping: epochSec / 30)
    }

    // Per-purpose keys derived from secret.hex with HKDF-SHA256 (PROTOCOL.md "Key derivation"). The "v1" in the
    // salt and labels is the key generation; it changes only if the derivation itself changes.
    private static let kdfSalt = Data("desk-presence/kdf/v1".utf8)

    /// HKDF-SHA256 (RFC 5869) of secret.hex with the fixed DeskPresence salt and the given label, 32 bytes.
    static func deriveKey(secret: Data, label: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: kdfSalt,
                               info: Data(label.utf8), outputByteCount: 32)
    }

    /// Key that signs v2 frames sent by `nodeId` (a different key per sender).
    static func bleTagKey(secret: Data, nodeId: UInt8) -> SymmetricKey {
        let hex = Array("0123456789abcdef")
        return deriveKey(secret: secret, label: "desk-presence/v1/ble-tag/" + String([hex[Int(nodeId >> 4)], hex[Int(nodeId & 0x0F)]]))
    }

    /// Key of the v2 keystream that hides node_id and flags.
    static func bleEncKey(secret: Data) -> SymmetricKey {
        deriveKey(secret: secret, label: "desk-presence/v1/ble-enc")
    }

    /// Lowercase hex of a derived key, for the self-test vectors only.
    static func hexString(of key: SymmetricKey) -> String {
        key.withUnsafeBytes { buf in buf.map { String(format: "%02x", $0) }.joined() }
    }

    private static func computeTag(secret: Data, version: UInt8, nodeId: UInt8, flags: UInt8, bucket: UInt32) -> Data {
        var msg = Data(capacity: 9)
        let label: UInt8 = version == versionV2 ? 0x32 : 0x31 // "DP2" / legacy "DP1"
        msg.append(contentsOf: [0x44, 0x50, label])
        msg.append(nodeId)
        msg.append(flags)
        var be = bucket.bigEndian
        withUnsafeBytes(of: &be) { msg.append(contentsOf: $0) }
        // v1 (legacy) frames are keyed with secret.hex itself; v2 with the sender's derived tag key.
        let key = version == versionV2 ? bleTagKey(secret: secret, nodeId: nodeId) : SymmetricKey(data: secret)
        let mac = HMAC<SHA256>.authenticationCode(for: msg, using: key)
        return Data(mac.prefix(8))
    }

    /// v2: 2-byte keystream that hides node_id and flags. The tag over the plaintext acts as a synthetic IV,
    /// so frames with different contents never share a keystream.
    private static func v2Keystream(secret: Data, bucket: UInt32, tag: Data) -> [UInt8] {
        var msg = Data(capacity: 16)
        msg.append(contentsOf: [0x44, 0x50, 0x32, 0x45]) // "DP2E"
        var be = bucket.bigEndian
        withUnsafeBytes(of: &be) { msg.append(contentsOf: $0) }
        msg.append(tag.prefix(8))
        let mac = HMAC<SHA256>.authenticationCode(for: msg, using: bleEncKey(secret: secret))
        return Array(mac.prefix(2))
    }

    /// Prefix of a pairing code; also the domain label of its checksum.
    static let pairingPrefix = "DPK1"
    private static let base32Alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    private static func pairingChecksum(_ secret: Data) -> Data {
        Data(SHA256.hash(data: Data(pairingPrefix.utf8) + secret).prefix(3))
    }

    /// Human-typeable form of secret.hex (PROTOCOL.md "Pairing code"): "DPK1-" and 14 groups of 4 base32
    /// characters encoding secret || SHA-256("DPK1" || secret)[0..<3]. Only shown on an explicit --pair.
    static func encodePairingCode(secret: Data) -> String? {
        guard secret.count == 32 else { return nil }
        let raw = secret + pairingChecksum(secret)
        var out = pairingPrefix
        var buffer = 0
        var bits = 0
        var chars = 0
        for byte in raw {
            buffer = ((buffer << 8) | Int(byte)) & 0xFFFF
            bits += 8
            while bits >= 5 {
                if chars % 4 == 0 { out.append("-") }
                out.append(base32Alphabet[(buffer >> (bits - 5)) & 31])
                bits -= 5
                chars += 1
            }
        }
        return out
    }

    /// Parses a pairing code (case, spaces and dashes are ignored). Nil when malformed or the checksum fails.
    static func decodePairingCode(_ code: String) -> Data? {
        var clean = code.uppercased().filter { !$0.isWhitespace && $0 != "-" }
        if clean.hasPrefix(pairingPrefix) { clean.removeFirst(pairingPrefix.count) }
        guard clean.count == 56 else { return nil }
        var raw = Data(capacity: 35)
        var buffer = 0
        var bits = 0
        for ch in clean {
            guard let v = base32Alphabet.firstIndex(of: ch) else { return nil }
            buffer = ((buffer << 5) | v) & 0xFFFF
            bits += 5
            if bits >= 8 {
                raw.append(UInt8(truncatingIfNeeded: buffer >> (bits - 8)))
                bits -= 8
            }
        }
        guard raw.count == 35 else { return nil }
        let secret = raw.prefix(32)
        let check = raw.suffix(3)
        var acc: UInt8 = 0
        for (a, b) in zip(check, pairingChecksum(Data(secret))) { acc |= a ^ b }
        return acc == 0 ? Data(secret) : nil
    }

    static func buildPayload(secret: Data, nodeId: UInt8, flags: UInt8, epochSec: Int64 = Int64(Date().timeIntervalSince1970), version: UInt8 = DPProtocol.version) -> Data {
        let bucket = currentBucket(epochSec: epochSec)
        let tag = computeTag(secret: secret, version: version, nodeId: nodeId, flags: flags, bucket: bucket)
        var wireNode = nodeId
        var wireFlags = flags
        if version == versionV2 {
            let ks = v2Keystream(secret: secret, bucket: bucket, tag: tag)
            wireNode ^= ks[0]
            wireFlags ^= ks[1]
        }
        var out = Data(capacity: payloadLen)
        out.append(version)
        out.append(wireNode)
        out.append(wireFlags)
        var be = bucket.bigEndian
        withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
        out.append(tag)
        return out
    }

    static func encodeLocalName(payload: Data) -> String {
        let b64 = payload.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "DP" + b64
    }

    static func decodeLocalName(_ name: String?) -> Data? {
        guard let name = name, name.hasPrefix("DP"), name.count == 22 else { return nil }
        var b64 = String(name.dropFirst(2))
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64.append("=") }
        guard let d = Data(base64Encoded: b64), d.count == payloadLen else { return nil }
        return d
    }

    /// Extracts 15-byte payload from CoreBluetooth ManufacturerData (2-byte LE company ID prefix + 15 bytes).
    static func extractFromManufacturerData(_ mfg: Data?) -> Data? {
        guard let mfg = mfg, mfg.count == 2 + payloadLen else { return nil }
        let cid = UInt16(mfg[0]) | (UInt16(mfg[1]) << 8)
        guard cid == companyID else { return nil }
        return Data(mfg.subdata(in: 2..<(2 + payloadLen)))
    }

    static func verifyPayload(secret: Data, payload: Data, nowEpochSec: Int64 = Int64(Date().timeIntervalSince1970), maxBucketSkew: Int64 = DPProtocol.receiverMaxBucketSkew) -> DecodedPacket? {
        guard payload.count == payloadLen, isSupportedVersion(payload[0]) else { return nil }
        let pktVersion = payload[0]
        var nodeId = payload[1]
        var flags = payload[2]
        let bucket = (UInt32(payload[3]) << 24) | (UInt32(payload[4]) << 16) | (UInt32(payload[5]) << 8) | UInt32(payload[6])
        let nowBucket = currentBucket(epochSec: nowEpochSec)
        let diff = abs(Int64(bucket) - Int64(nowBucket))
        guard diff <= maxBucketSkew else { return nil }

        let received = payload.subdata(in: 7..<15)
        if pktVersion == versionV2 {
            let ks = v2Keystream(secret: secret, bucket: bucket, tag: received)
            nodeId ^= ks[0]
            flags ^= ks[1]
        }
        let expected = computeTag(secret: secret, version: pktVersion, nodeId: nodeId, flags: flags, bucket: bucket)
        var acc: UInt8 = 0
        for i in 0..<8 { acc |= (received[i] ^ expected[i]) }
        guard acc == 0 else { return nil }
        return DecodedPacket(nodeId: nodeId, flags: flags, bucket: bucket, version: pktVersion)
    }
}
