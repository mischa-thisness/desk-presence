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

    static func currentBucket(epochSec: Int64 = Int64(Date().timeIntervalSince1970)) -> UInt32 {
        UInt32(max(0, epochSec / 30))
    }

    private static func computeTag(secret: Data, version: UInt8, nodeId: UInt8, flags: UInt8, bucket: UInt32) -> Data {
        var msg = Data(capacity: 9)
        let label: UInt8 = version == versionV2 ? 0x32 : 0x31 // "DP2" / legacy "DP1"
        msg.append(contentsOf: [0x44, 0x50, label])
        msg.append(nodeId)
        msg.append(flags)
        var be = bucket.bigEndian
        withUnsafeBytes(of: &be) { msg.append(contentsOf: $0) }
        let key = SymmetricKey(data: secret)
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
        let mac = HMAC<SHA256>.authenticationCode(for: msg, using: SymmetricKey(data: secret))
        return Array(mac.prefix(2))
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
