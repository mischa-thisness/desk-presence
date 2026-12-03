package us.thisness.deskbeacon;

import android.os.ParcelUuid;
import android.util.Base64;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;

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

    private static byte[] computeTag(byte[] secret, byte version, byte nodeId, byte flags, long bucket) {
        ByteBuffer msg = ByteBuffer.allocate(9).order(ByteOrder.BIG_ENDIAN);
        msg.put((byte) 'D').put((byte) 'P').put(version == VERSION_V2 ? (byte) '2' : (byte) '1');
        msg.put(nodeId);
        msg.put(flags);
        msg.putInt((int) (bucket & 0xFFFFFFFFL));
        return Arrays.copyOf(hmacSha256(secret, msg.array()), 8);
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
        return Arrays.copyOf(hmacSha256(secret, msg.array()), 2);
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
