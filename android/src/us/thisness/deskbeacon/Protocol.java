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

    public static final byte VERSION = 0x01;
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

    private static byte[] computeTag(byte[] secret, byte nodeId, byte flags, long bucket) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            ByteBuffer msg = ByteBuffer.allocate(9).order(ByteOrder.BIG_ENDIAN);
            msg.put((byte) 'D').put((byte) 'P').put((byte) '1');
            msg.put(nodeId);
            msg.put(flags);
            msg.putInt((int) (bucket & 0xFFFFFFFFL));
            byte[] full = mac.doFinal(msg.array());
            return Arrays.copyOf(full, 8);
        } catch (Exception e) {
            throw new RuntimeException("HMAC failure", e);
        }
    }

    public static byte[] buildPayload(byte[] secret, byte nodeId, int flags, long epochSec) {
        long bucket = currentBucket(epochSec);
        byte f = (byte) (flags & 0xFF);
        byte[] tag = computeTag(secret, nodeId, f, bucket);
        ByteBuffer out = ByteBuffer.allocate(PAYLOAD_LEN).order(ByteOrder.BIG_ENDIAN);
        out.put(VERSION);
        out.put(nodeId);
        out.put(f);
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
        if (payload[0] != VERSION) return null;
        byte nodeId = payload[1];
        byte flags = payload[2];
        long bucket = ByteBuffer.wrap(payload, 3, 4).order(ByteOrder.BIG_ENDIAN).getInt() & 0xFFFFFFFFL;
        long nowBucket = currentBucket(nowEpochSec);
        if (Math.abs(bucket - nowBucket) > 1L) return null;

        byte[] receivedTag = Arrays.copyOfRange(payload, 7, 15);
        byte[] expectedTag = computeTag(secret, nodeId, flags, bucket);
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
