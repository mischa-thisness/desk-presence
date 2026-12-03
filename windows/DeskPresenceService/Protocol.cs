using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace DeskPresence;

public static class DPProtocol
{
    public static readonly Guid ServiceUuid = new("0000FD43-0000-1000-8000-00805F9B34FB");
    public const ushort CompanyId = 0x4D47;
    public const byte Version = 0x01;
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

    public readonly record struct DecodedPacket(byte NodeId, byte Flags, uint Bucket);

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

    private static byte[] ComputeTag(byte[] secret, byte nodeId, byte flags, uint bucket)
    {
        Span<byte> msg = stackalloc byte[9];
        msg[0] = (byte)'D';
        msg[1] = (byte)'P';
        msg[2] = (byte)'1';
        msg[3] = nodeId;
        msg[4] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(msg.Slice(5, 4), bucket);
        var full = HMACSHA256.HashData(secret, msg);
        return full[..8];
    }

    public static byte[] BuildPayload(byte[] secret, byte nodeId, byte flags, long? epochSec = null)
    {
        uint bucket = CurrentBucket(epochSec);
        var tag = ComputeTag(secret, nodeId, flags, bucket);
        var outBuf = new byte[PayloadLen];
        outBuf[0] = Version;
        outBuf[1] = nodeId;
        outBuf[2] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(outBuf.AsSpan(3, 4), bucket);
        Buffer.BlockCopy(tag, 0, outBuf, 7, 8);
        return outBuf;
    }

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
        if (payload[0] != Version) return null;
        byte nodeId = payload[1];
        byte flags = payload[2];
        uint bucket = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(3, 4));
        uint nowBucket = CurrentBucket(nowEpochSec);
        if (Math.Abs((long)bucket - nowBucket) > maxBucketSkew) return null;

        var expected = ComputeTag(secret, nodeId, flags, bucket);
        if (!CryptographicOperations.FixedTimeEquals(payload.Slice(7, 8), expected)) return null;
        return new DecodedPacket(nodeId, flags, bucket);
    }

    /// Pipe leaf name of the Credential Provider inside the LogonUI of the given session
    /// (\\.\pipe\DeskPresenceCP-&lt;session id&gt;). A daemon only ever connects to its own session's pipe.
    public static string PipeNameForSession(int sessionId) => $"DeskPresenceCP-{sessionId}";

    /// Builds a signed 1-time pipe command token verified by DeskPresenceCP.dll inside LogonUI.exe.
    /// Supported verbs: "UNLOCK", "WAKE", "SLEEP".
    public static byte[] BuildPipeCommand(byte[] secret, string verb)
    {
        long ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string prefix = $"DP1-{verb}:{ts}";
        byte[] msg = Encoding.ASCII.GetBytes(prefix);
        byte[] mac = HMACSHA256.HashData(secret, msg);
        string line = $"{prefix}:{Convert.ToHexString(mac)}\n";
        return Encoding.ASCII.GetBytes(line);
    }

    /// Builds a signed 1-time pipe unlock token verified by DeskPresenceCP.dll inside LogonUI.exe.
    public static byte[] BuildPipeUnlockToken(byte[] secret) => BuildPipeCommand(secret, "UNLOCK");
}
