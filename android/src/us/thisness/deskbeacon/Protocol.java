package us.thisness.deskbeacon;

import android.os.ParcelUuid;
import android.util.Base64;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class Protocol {
    public static final ParcelUuid SERVICE_UUID =
            ParcelUuid.fromString("0000FD43-0000-1000-8000-00805F9B34FB");
    public static final int COMPANY_ID = 0x4D47;

    /** Legacy frames: node_id and flags in cleartext. Still accepted from senders that are not updated yet. */
    public static final byte VERSION_V1 = 0x01;
    /** Current frames: node_id and flags encrypted under a per-frame keystream (PROTOCOL.md). */
    public static final byte VERSION_V2 = 0x02;
    /** Version this app emits. */
    public static final byte VERSION = VERSION_V2;
    public static final byte NODE_PHONE = 0x01;
    public static final byte NODE_MAC = 0x02;
    public static final byte NODE_WINDOWS = 0x03;

    public static final int FLAG_WIRELESS_DOCKED = 0x01;
    public static final int FLAG_DEVICE_UNLOCKED = 0x02;
    public static final int FLAG_SCREEN_ON       = 0x04;
    public static final int FLAG_RAW_WIRELESS    = 0x08;
    public static final int FLAG_SLEEP_MODE      = 0x10;

    public static final int PAYLOAD_LEN = 15;

    public static final class DecodedPacket {
        public final byte nodeId;
        public final int flags;
        public final long bucket;

        public DecodedPacket(byte nodeId, int flags, long bucket) {
            this.nodeId = nodeId;
            this.flags = flags;
            this.bucket = bucket;
        }
    }

    public static byte[] hexToBytes(String hex) {
        String clean = hex.trim();
        if (clean.length() != 64) return null;
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(clean.charAt(i * 2), 16);
            int lo = Character.digit(clean.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static long currentBucket(long epochSec) {
        return epochSec / 30L;
    }

    private static byte[] hmacSha256(byte[] secret, byte[] msg) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return mac.doFinal(msg);
        } catch (Exception e) {
            throw new RuntimeException("HMAC failure", e);
        }
    }

    // Per-purpose keys derived from secret.hex with HKDF-SHA256 (PROTOCOL.md "Key derivation"). The "v1"
    // in the salt and labels is the key generation; it changes only if the derivation itself changes.
    private static final byte[] KDF_SALT = "desk-presence/kdf/v1".getBytes(StandardCharsets.US_ASCII);

    /** HKDF-SHA256 (RFC 5869) of secret.hex with the fixed DeskPresence salt and the given label, 32 bytes. */
    public static byte[] deriveKey(byte[] secret, String label) {
        byte[] prk = hmacSha256(KDF_SALT, secret);
        byte[] labelBytes = label.getBytes(StandardCharsets.US_ASCII);
        byte[] info = Arrays.copyOf(labelBytes, labelBytes.length + 1);
        info[labelBytes.length] = 0x01;
        byte[] okm = hmacSha256(prk, info);
        Arrays.fill(prk, (byte) 0);
        return okm;
    }

    /** Key that signs v2 frames sent by nodeId (a different key per sender). */
    public static byte[] bleTagKey(byte[] secret, byte nodeId) {
        return deriveKey(secret, String.format(Locale.ROOT, "desk-presence/v1/ble-tag/%02x", nodeId & 0xFF));
    }

    /** Key of the v2 keystream that hides node_id and flags. */
    public static byte[] bleEncKey(byte[] secret) {
        return deriveKey(secret, "desk-presence/v1/ble-enc");
    }

    private static byte[] computeTag(byte[] secret, byte version, byte nodeId, byte flags, long bucket) {
        ByteBuffer msg = ByteBuffer.allocate(9).order(ByteOrder.BIG_ENDIAN);
        msg.put((byte) 'D').put((byte) 'P').put(version == VERSION_V2 ? (byte) '2' : (byte) '1');
        msg.put(nodeId);
        msg.put(flags);
        msg.putInt((int) (bucket & 0xFFFFFFFFL));
        // v1 (legacy) frames are keyed with secret.hex itself; v2 with the sender's derived tag key.
        if (version != VERSION_V2) return Arrays.copyOf(hmacSha256(secret, msg.array()), 8);
        byte[] key = bleTagKey(secret, nodeId);
        try {
            return Arrays.copyOf(hmacSha256(key, msg.array()), 8);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /**
     * v2: 2-byte keystream that hides node_id and flags. The tag over the plaintext acts as a
     * synthetic IV, so frames with different contents never share a keystream.
     */
    private static byte[] v2Keystream(byte[] secret, long bucket, byte[] tag) {
        ByteBuffer msg = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN);
        msg.put((byte) 'D').put((byte) 'P').put((byte) '2').put((byte) 'E');
        msg.putInt((int) (bucket & 0xFFFFFFFFL));
        msg.put(tag, 0, 8);
        byte[] key = bleEncKey(secret);
        try {
            return Arrays.copyOf(hmacSha256(key, msg.array()), 2);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** Prefix of a pairing code; also the domain label of its checksum. */
    public static final String PAIRING_PREFIX = "DPK1";
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private static byte[] pairingChecksum(byte[] secret) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(PAIRING_PREFIX.getBytes(StandardCharsets.US_ASCII));
            sha.update(secret);
            return Arrays.copyOf(sha.digest(), 3);
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 failure", e);
        }
    }

    /**
     * Parses a pairing code from a workstation's --pair / --rotate-secret (PROTOCOL.md "Pairing code"):
     * "DPK1-" and 14 groups of 4 base32 characters encoding secret || SHA-256("DPK1" || secret)[0..3].
     * Case, spaces and dashes are ignored. Returns null when malformed or the checksum fails.
     */
    public static byte[] decodePairingCode(String code) {
        if (code == null) return null;
        StringBuilder clean = new StringBuilder(64);
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            if (c == '-' || Character.isWhitespace(c)) continue;
            clean.append(Character.toUpperCase(c));
        }
        String s = clean.toString();
        if (s.startsWith(PAIRING_PREFIX)) s = s.substring(PAIRING_PREFIX.length());
        if (s.length() != 56) return null;
        byte[] raw = new byte[35];
        int buffer = 0;
        int bits = 0;
        int pos = 0;
        for (int i = 0; i < s.length(); i++) {
            int v = BASE32_ALPHABET.indexOf(s.charAt(i));
            if (v < 0) return null;
            buffer = ((buffer << 5) | v) & 0xFFFF;
            bits += 5;
            if (bits >= 8) {
                raw[pos++] = (byte) (buffer >> (bits - 8));
                bits -= 8;
            }
        }
        byte[] secret = Arrays.copyOf(raw, 32);
        boolean ok = MessageDigest.isEqual(Arrays.copyOfRange(raw, 32, 35), pairingChecksum(secret));
        Arrays.fill(raw, (byte) 0);
        if (ok) return secret;
        Arrays.fill(secret, (byte) 0);
        return null;
    }

    /** Lowercase hex, the secret.hex file format. */
    public static String bytesToHex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
        return sb.toString();
    }

    public static boolean isSupportedVersion(byte version) {
        return version == VERSION_V1 || version == VERSION_V2;
    }

    public static byte[] buildPayload(byte[] secret, byte nodeId, int flags, long epochSec) {
        return buildPayload(secret, nodeId, flags, epochSec, VERSION);
    }

    public static byte[] buildPayload(byte[] secret, byte nodeId, int flags, long epochSec, byte version) {
        long bucket = currentBucket(epochSec);
        byte f = (byte) (flags & 0xFF);
        byte[] tag = computeTag(secret, version, nodeId, f, bucket);
        byte wireNode = nodeId;
        byte wireFlags = f;
        if (version == VERSION_V2) {
            byte[] ks = v2Keystream(secret, bucket, tag);
            wireNode = (byte) (wireNode ^ ks[0]);
            wireFlags = (byte) (wireFlags ^ ks[1]);
        }
        ByteBuffer out = ByteBuffer.allocate(PAYLOAD_LEN).order(ByteOrder.BIG_ENDIAN);
        out.put(version);
        out.put(wireNode);
        out.put(wireFlags);
        out.putInt((int) (bucket & 0xFFFFFFFFL));
        out.put(tag);
        return out.array();
    }

    public static byte[] decodeLocalName(String localName) {
        if (localName == null || !localName.startsWith("DP") || localName.length() != 22) {
            return null;
        }
        try {
            byte[] raw = Base64.decode(
                    localName.substring(2),
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            return raw != null && raw.length == PAYLOAD_LEN ? raw : null;
        } catch (Exception e) {
            return null;
        }
    }

    public static DecodedPacket verifyPayload(byte[] secret, byte[] payload, long nowEpochSec) {
        if (secret == null || payload == null || payload.length != PAYLOAD_LEN) return null;
        byte version = payload[0];
        if (!isSupportedVersion(version)) return null;
        byte nodeId = payload[1];
        byte flags = payload[2];
        long bucket = ByteBuffer.wrap(payload, 3, 4).order(ByteOrder.BIG_ENDIAN).getInt() & 0xFFFFFFFFL;
        long nowBucket = currentBucket(nowEpochSec);
        if (Math.abs(bucket - nowBucket) > 1L) return null;

        byte[] receivedTag = Arrays.copyOfRange(payload, 7, 15);
        if (version == VERSION_V2) {
            byte[] ks = v2Keystream(secret, bucket, receivedTag);
            nodeId = (byte) (nodeId ^ ks[0]);
            flags = (byte) (flags ^ ks[1]);
        }
        byte[] expectedTag = computeTag(secret, version, nodeId, flags, bucket);
        if (!MessageDigest.isEqual(receivedTag, expectedTag)) return null;
        return new DecodedPacket(nodeId, flags & 0xFF, bucket);
    }

    public static String nodeName(byte nodeId) {
        if (nodeId == NODE_PHONE) return "phone-beacon";
        if (nodeId == NODE_MAC) return "mac-workstation";
        if (nodeId == NODE_WINDOWS) return "win-workstation";
        return "node-" + (nodeId & 0xFF);
    }
}
