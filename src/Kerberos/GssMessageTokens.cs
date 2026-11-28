using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using static Smb.Kerberos.KerberosIana.KeyUsage;

namespace Smb.Kerberos;

[Flags]
public enum GssTokenFlags : byte
{
    None = 0,
    SentByAcceptor = 1,
    Sealed = 2,
    AcceptorSubkey = 4,
}

[Flags]
public enum GssStatus
{
    BadBindings = 1 << 0,
    BadMechanism = 1 << 1,
    BadName = 1 << 2,
    BadNameType = 1 << 3,
    BadStatus = 1 << 4,
    BadSignature = 1 << 5,
    BadMic = 1 << 6,
    ContextExpired = 1 << 7,
    CredentialsExpired = 1 << 8,
    DefectiveCredential = 1 << 9,
    DefectiveToken = 1 << 10,
    Failure = 1 << 11,
    NoContext = 1 << 12,
    NoCredentials = 1 << 13,
    BadProtectionQuality = 1 << 14,
    Unauthorized = 1 << 15,
    Unavailable = 1 << 16,
    DuplicateElement = 1 << 17,
    NotMechanismName = 1 << 18,
    Complete = 1 << 19,
    ContinueNeeded = 1 << 20,
    DuplicateToken = 1 << 21,
    OldToken = 1 << 22,
    UnsequencedToken = 1 << 23,
    GapToken = 1 << 24,
}

public sealed record GssMicToken
{
    public GssTokenFlags Flags { get; init; }
    public ulong SequenceNumber { get; init; }
    public byte[] Checksum { get; init; }

    public GssMicToken(GssTokenFlags flags, ulong sequenceNumber, byte[] checksum)
    {
        Flags = flags;
        SequenceNumber = sequenceNumber;
        Checksum = checksum;
    }

    public static GssMicToken Create(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage = GSSAPI_INITIATOR_SIGN, GssTokenFlags flags = GssTokenFlags.None, ulong sequenceNumber = 0)
    {
        var checksum = ComputeChecksum(payload, key, usage, flags, sequenceNumber);
        return new GssMicToken(flags, sequenceNumber, checksum);
    }

    public static GssMicToken Decode(ReadOnlySpan<byte> bytes, bool expectFromAcceptor)
    {
        GssMessageHeader.Verify(bytes, 4, expectFromAcceptor);
        if (!bytes.Slice(3, 5).SequenceEqual(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }))
            ThrowInvalidFiller();
        if (bytes.Length == GssWrapToken.HeaderLength)
            ThrowMissingChecksum();

        return new GssMicToken((GssTokenFlags)bytes[2], BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]), bytes[GssWrapToken.HeaderLength..].ToArray());

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidFiller() => throw new FormatException("Invalid GSS MIC filler.");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowMissingChecksum() => throw new FormatException("Missing GSS MIC checksum.");
    }

    public byte[] Encode()
    {
        if (Checksum is not { Length: > 0 })
            ThrowMissingChecksum();

        return [.. BuildHeader(Flags, SequenceNumber), .. Checksum];

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowMissingChecksum() => throw new InvalidOperationException("Missing GSS MIC checksum.");
    }

    public bool Verify(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage) => VerifyStatus(payload, key, usage) == GssStatus.Complete;

    public GssStatus VerifyStatus(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage)
    {
        if (Checksum is not { Length: > 0 })
            return GssStatus.DefectiveToken;

        return CryptographicOperations.FixedTimeEquals(Checksum, ComputeChecksum(payload, key, usage, Flags, SequenceNumber)) ? GssStatus.Complete : GssStatus.BadSignature;
    }

    private static byte[] BuildHeader(GssTokenFlags flags, ulong sequence)
    {
        var header = GssMessageHeader.Create(4, flags, sequence);
        header.AsSpan(3, 5).Fill(0xFF);
        return header;
    }

    private static byte[] ComputeChecksum(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage, GssTokenFlags flags, ulong sequence)
        => KerberosCryptography.Checksum([.. payload, .. BuildHeader(flags, sequence)], key, usage).Value;
}

public sealed record GssWrapToken
{
    /// <summary>The fixed header length in bytes of a GSS Wrap or MIC token.</summary>
    public const int HeaderLength = 16;

    public GssTokenFlags Flags { get; init; }
    public ushort RotationCount { get; init; }
    public ulong SequenceNumber { get; init; }
    public byte[] Payload { get; init; }
    public byte[] Checksum { get; init; }

    /// <summary>The byte count written to the integrity Wrap token's EC field.</summary>
    public int ChecksumLength => Checksum?.Length ?? 0;

    public GssWrapToken(GssTokenFlags flags, ushort rotationCount, ulong sequenceNumber, byte[] payload, byte[] checksum)
    {
        Flags = flags;
        RotationCount = rotationCount;
        SequenceNumber = sequenceNumber;
        Payload = payload;
        Checksum = checksum;
    }

    public static GssWrapToken Create(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage = GSSAPI_INITIATOR_SEAL, GssTokenFlags flags = GssTokenFlags.None, ulong sequenceNumber = 0)
    {
        var checksum = ComputeChecksum(payload, key, usage, flags, sequenceNumber);
        return new GssWrapToken(flags, 0, sequenceNumber, payload.ToArray(), checksum);
    }

    public static GssWrapToken Decode(ReadOnlySpan<byte> bytes, bool expectFromAcceptor)
    {
        GssMessageHeader.Verify(bytes, 5, expectFromAcceptor);
        if (bytes[3] != 0xFF)
            ThrowInvalidFiller();

        var checksumLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[4..]);
        if (checksumLength == 0 || checksumLength > bytes.Length - HeaderLength)
            ThrowInvalidChecksumLength();

        var rotation = BinaryPrimitives.ReadUInt16BigEndian(bytes[6..]);
        var sequence = BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]);
        return new GssWrapToken((GssTokenFlags)bytes[2], rotation, sequence, bytes[HeaderLength..^checksumLength].ToArray(), bytes[^checksumLength..].ToArray());

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidFiller() => throw new FormatException("Invalid GSS Wrap filler.");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidChecksumLength() => throw new FormatException("Invalid GSS Wrap checksum length.");
    }

    public byte[] Encode()
    {
        if (ChecksumLength == 0)
            ThrowMissingChecksum();
        if (Payload is null)
            ThrowMissingPayload();

        var header = GssMessageHeader.Create(5, Flags, SequenceNumber);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), checked((ushort)ChecksumLength));
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6), RotationCount);
        return [.. header, .. Payload, .. Checksum];

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowMissingChecksum() => throw new InvalidOperationException("Missing GSS Wrap checksum.");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowMissingPayload() => throw new InvalidOperationException("Missing GSS Wrap payload.");
    }

    public bool Verify(EncryptionKey key, uint usage) => VerifyStatus(key, usage) == GssStatus.Complete;

    public GssStatus VerifyStatus(EncryptionKey key, uint usage)
    {
        if (ChecksumLength is 0 or > ushort.MaxValue || Payload is null)
            return GssStatus.DefectiveToken;

        return CryptographicOperations.FixedTimeEquals(Checksum, ComputeChecksum(Payload, key, usage, Flags, SequenceNumber)) ? GssStatus.Complete : GssStatus.BadSignature;
    }

    private static byte[] ComputeChecksum(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage, GssTokenFlags flags, ulong sequence)
        => KerberosCryptography.Checksum([.. payload, .. GssMessageHeader.Create(5, flags, sequence)], key, usage).Value;
}

internal static class GssMessageHeader
{
    internal static byte[] Create(byte id, GssTokenFlags flags, ulong sequence)
    {
        var header = new byte[GssWrapToken.HeaderLength];
        header[0] = id;
        header[1] = 4;
        header[2] = (byte)flags;
        header[3] = 0xFF;
        BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(8), sequence);
        return header;
    }

    internal static void Verify(ReadOnlySpan<byte> bytes, byte id, bool expectFromAcceptor)
    {
        if (bytes.Length < GssWrapToken.HeaderLength || bytes[0] != id || bytes[1] != 4)
            ThrowInvalidHeader();
        if ((((GssTokenFlags)bytes[2] & GssTokenFlags.SentByAcceptor) != 0) != expectFromAcceptor)
            ThrowUnexpectedDirection();

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidHeader() => throw new FormatException("Invalid GSS message token header.");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowUnexpectedDirection() => throw new FormatException("Unexpected GSS message token direction.");
    }
}
