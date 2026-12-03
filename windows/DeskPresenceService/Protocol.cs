using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace DeskPresence;

public static class DPProtocol
{
    public static readonly Guid ServiceUuid = new("0000FD43-0000-1000-8000-00805F9B34FB");
    public const ushort CompanyId = 0x4D47;
    /// Legacy frames: node_id and flags in cleartext. Still accepted from senders that are not updated yet.
    public const byte VersionV1 = 0x01;
    /// Current frames: node_id and flags encrypted under a per-frame keystream (PROTOCOL.md).
    public const byte VersionV2 = 0x02;
    /// Version every sender emits.
    public const byte Version = VersionV2;
    public const byte NodePixel = 0x01;
    public const byte NodeMac = 0x02;
    public const byte NodeWindows = 0x03;

    public const byte FlagWirelessDocked = 0x01;
    public const byte FlagDeviceUnlocked = 0x02;
    public const byte FlagScreenOn = 0x04;
    public const byte FlagRawWireless = 0x08;
    public const byte FlagSleepMode = 0x10;

    public const int PayloadLen = 15;

    /// <summary>
    /// Receivers accept |bucket - now_bucket| <= 1, so a captured advert stays valid for at most ~60 s
    /// (30-60 s depending on where in its bucket it was recorded) and phone/desk clocks may differ by up to ~30 s.
    /// </summary>
    public const int ReceiverMaxBucketSkew = 1;

    public readonly record struct DecodedPacket(byte NodeId, byte Flags, uint Bucket, byte PayloadVersion);

    public static byte[]? HexToBytes(string hex)
    {
        var clean = hex.Trim();
        if (clean.Length != 64) return null;
        try { return Convert.FromHexString(clean); }
        catch { return null; }
    }

    public static uint CurrentBucket(long? epochSec = null)
    {
        long ep = epochSec ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return (uint)Math.Max(0, ep / 30);
    }

    private static byte[] ComputeTag(byte[] secret, byte version, byte nodeId, byte flags, uint bucket)
    {
        Span<byte> msg = stackalloc byte[9];
        msg[0] = (byte)'D';
        msg[1] = (byte)'P';
        msg[2] = version == VersionV2 ? (byte)'2' : (byte)'1';
        msg[3] = nodeId;
        msg[4] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(msg.Slice(5, 4), bucket);
        var full = HMACSHA256.HashData(secret, msg);
        return full[..8];
    }

    /// v2: 2-byte keystream that hides node_id and flags. The tag over the plaintext acts as a synthetic IV,
    /// so frames with different contents never share a keystream.
    private static byte[] V2Keystream(byte[] secret, uint bucket, ReadOnlySpan<byte> tag)
    {
        Span<byte> msg = stackalloc byte[16];
        msg[0] = (byte)'D';
        msg[1] = (byte)'P';
        msg[2] = (byte)'2';
        msg[3] = (byte)'E';
        BinaryPrimitives.WriteUInt32BigEndian(msg.Slice(4, 4), bucket);
        tag[..8].CopyTo(msg.Slice(8, 8));
        return HMACSHA256.HashData(secret, msg)[..2];
    }

    public static byte[] BuildPayload(byte[] secret, byte nodeId, byte flags, long? epochSec = null, byte version = Version)
    {
        uint bucket = CurrentBucket(epochSec);
        var tag = ComputeTag(secret, version, nodeId, flags, bucket);
        var outBuf = new byte[PayloadLen];
        outBuf[0] = version;
        outBuf[1] = nodeId;
        outBuf[2] = flags;
        if (version == VersionV2)
        {
            var ks = V2Keystream(secret, bucket, tag);
            outBuf[1] ^= ks[0];
            outBuf[2] ^= ks[1];
        }
        BinaryPrimitives.WriteUInt32BigEndian(outBuf.AsSpan(3, 4), bucket);
        Buffer.BlockCopy(tag, 0, outBuf, 7, 8);
        return outBuf;
    }

    public static bool IsSupportedVersion(byte version) => version is VersionV1 or VersionV2;

    public static byte[]? DecodeLocalName(string? localName)
    {
        if (string.IsNullOrEmpty(localName) || !localName.StartsWith("DP", StringComparison.Ordinal) || localName.Length != 22)
            return null;
        string b64 = localName[2..].Replace('-', '+').Replace('_', '/');
        while (b64.Length % 4 != 0) b64 += "=";
        try
        {
            byte[] raw = Convert.FromBase64String(b64);
            return raw.Length == PayloadLen ? raw : null;
        }
        catch
        {
            return null;
        }
    }

    public static DecodedPacket? VerifyPayload(byte[] secret, ReadOnlySpan<byte> payload, long? nowEpochSec = null, int maxBucketSkew = ReceiverMaxBucketSkew)
    {
        if (secret.Length != 32 || payload.Length != PayloadLen) return null;
        byte version = payload[0];
        if (!IsSupportedVersion(version)) return null;
        byte nodeId = payload[1];
        byte flags = payload[2];
        uint bucket = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(3, 4));
        uint nowBucket = CurrentBucket(nowEpochSec);
        if (Math.Abs((long)bucket - nowBucket) > maxBucketSkew) return null;

        if (version == VersionV2)
        {
            var ks = V2Keystream(secret, bucket, payload.Slice(7, 8));
            nodeId ^= ks[0];
            flags ^= ks[1];
        }
        var expected = ComputeTag(secret, version, nodeId, flags, bucket);
        if (!CryptographicOperations.FixedTimeEquals(payload.Slice(7, 8), expected)) return null;
        return new DecodedPacket(nodeId, flags, bucket, version);
    }

    /// Pipe leaf name of the Credential Provider inside the LogonUI of the given session
    /// (\\.\pipe\DeskPresenceCP-&lt;session id&gt;). A daemon only ever connects to its own session's pipe.
    public static string PipeNameForSession(int sessionId) => $"DeskPresenceCP-{sessionId}";

    /// Length of the lowercase hex nonce in a DP2 pipe challenge (16 random bytes from the provider).
    public const int PipeNonceHexLen = 32;

    /// Parses the challenge the Credential Provider sends first on every pipe connection:
    /// <c>DP2-CHALLENGE:&lt;session id&gt;:&lt;32 lowercase hex nonce&gt;</c>. Anything else (for example an
    /// ERR_SESSION / ERR_NOT_CONSOLE refusal, or nothing from an outdated DLL) is not a challenge.
    public static bool TryParsePipeChallenge(string line, out int sessionId, out string nonceHex)
    {
        sessionId = -1;
        nonceHex = "";
        string[] parts = line.Trim().Split(':');
        if (parts.Length != 3 || parts[0] != "DP2-CHALLENGE") return false;
        if (parts[1].Length is 0 or > 10 || !parts[1].All(char.IsAsciiDigit)
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int session)) return false;
        if (parts[2].Length != PipeNonceHexLen || !parts[2].All(char.IsAsciiHexDigitLower)) return false;
        sessionId = session;
        nonceHex = parts[2];
        return true;
    }

    /// Builds the signed answer to one pipe challenge, verified by DeskPresenceCP.dll inside LogonUI.exe:
    /// <c>DP2-&lt;VERB&gt;:&lt;session id&gt;:&lt;nonce&gt;:&lt;HMAC-SHA256 hex&gt;</c>, HMAC over the part before the last colon.
    /// The provider issues a fresh nonce per connection, so a frame is valid only on the connection it answers.
    /// Supported verbs: "UNLOCK", "WAKE", "SLEEP".
    public static byte[] BuildPipeCommand(byte[] secret, string verb, int sessionId, string nonceHex)
    {
        string prefix = $"DP2-{verb}:{sessionId.ToString(CultureInfo.InvariantCulture)}:{nonceHex}";
        byte[] mac = HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes(prefix));
        return Encoding.ASCII.GetBytes($"{prefix}:{Convert.ToHexString(mac)}\n");
    }
}
