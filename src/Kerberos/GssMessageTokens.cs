using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Smb.Kerberos;

[Flags]
public enum GssTokenFlags : byte
{
    None = 0,
    SentByAcceptor = 1,
    Sealed = 2,
    AcceptorSubkey = 4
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
    GapToken = 1 << 24
}

public sealed record GssMicToken(GssTokenFlags Flags, ulong SequenceNumber, byte[] Checksum)
{
    public static GssMicToken Create(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage = 25,
        GssTokenFlags flags = GssTokenFlags.None, ulong sequenceNumber = 0)
    {
        byte[] checksum = ComputeChecksum(payload, key, usage, flags, sequenceNumber);
        return new(flags, sequenceNumber, checksum);
    }

    public static GssMicToken Decode(ReadOnlySpan<byte> bytes, bool expectFromAcceptor)
    {
        GssMessageHeader.Verify(bytes, 4, expectFromAcceptor);
        if (!bytes.Slice(3, 5).SequenceEqual(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }))
            throw new FormatException("Invalid GSS MIC filler.");
        return new((GssTokenFlags)bytes[2], BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]), bytes[16..].ToArray());
    }

    public byte[] Encode() => [.. BuildHeader(Flags, SequenceNumber), .. Checksum];

    public bool Verify(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage)
        => CryptographicOperations.FixedTimeEquals(Checksum, ComputeChecksum(payload, key, usage, Flags, SequenceNumber));

    private static byte[] BuildHeader(GssTokenFlags flags, ulong sequence)
    {
        byte[] header = GssMessageHeader.Create(4, flags, sequence);
        header.AsSpan(3, 5).Fill(0xFF);
        return header;
    }

    private static byte[] ComputeChecksum(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage,
        GssTokenFlags flags, ulong sequence)
        => KerberosCryptography.Checksum([.. payload, .. BuildHeader(flags, sequence)], key, usage).Value;
}

public sealed record GssWrapToken(GssTokenFlags Flags, ushort RotationCount, ulong SequenceNumber, byte[] Payload, byte[] Checksum)
{
    public static GssWrapToken Create(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage = 24,
        GssTokenFlags flags = GssTokenFlags.None, ulong sequenceNumber = 0)
    {
        byte[] checksum = ComputeChecksum(payload, key, usage, flags, sequenceNumber);
        return new(flags, 0, sequenceNumber, payload.ToArray(), checksum);
    }

    public static GssWrapToken Decode(ReadOnlySpan<byte> bytes, bool expectFromAcceptor)
    {
        GssMessageHeader.Verify(bytes, 5, expectFromAcceptor);
        if (bytes[3] != 0xFF)
            throw new FormatException("Invalid GSS Wrap filler.");
        ushort checksumLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[4..]);
        if (checksumLength > bytes.Length - GssMessageHeader.Length)
            throw new FormatException("Invalid GSS Wrap checksum length.");
        ushort rotation = BinaryPrimitives.ReadUInt16BigEndian(bytes[6..]);
        ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]);
        return new((GssTokenFlags)bytes[2], rotation, sequence, bytes[16..^checksumLength].ToArray(), bytes[^checksumLength..].ToArray());
    }

    public byte[] Encode()
    {
        byte[] header = GssMessageHeader.Create(5, Flags, SequenceNumber);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), checked((ushort)Checksum.Length));
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6), RotationCount);
        return [.. header, .. Payload, .. Checksum];
    }

    public bool Verify(EncryptionKey key, uint usage)
        => CryptographicOperations.FixedTimeEquals(Checksum, ComputeChecksum(Payload, key, usage, Flags, SequenceNumber));

    private static byte[] ComputeChecksum(ReadOnlySpan<byte> payload, EncryptionKey key, uint usage,
        GssTokenFlags flags, ulong sequence)
        => KerberosCryptography.Checksum([.. payload, .. GssMessageHeader.Create(5, flags, sequence)], key, usage).Value;
}

internal static class GssMessageHeader
{
    internal const int Length = 16;

    internal static byte[] Create(byte id, GssTokenFlags flags, ulong sequence)
    {
        byte[] header = new byte[Length];
        header[0] = id;
        header[1] = 4;
        header[2] = (byte)flags;
        header[3] = 0xFF;
        BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(8), sequence);
        return header;
    }

    internal static void Verify(ReadOnlySpan<byte> bytes, byte id, bool expectFromAcceptor)
    {
        if (bytes.Length < Length || bytes[0] != id || bytes[1] != 4)
            throw new FormatException("Invalid GSS message token header.");
        if ((((GssTokenFlags)bytes[2] & GssTokenFlags.SentByAcceptor) != 0) != expectFromAcceptor)
            throw new FormatException("Unexpected GSS message token direction.");
    }
}
