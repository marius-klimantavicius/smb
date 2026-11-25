using System.Buffers.Binary;

namespace Smb.Authentication;

[Flags]
internal enum NtlmFlags : uint
{
    Unicode = 0x00000001,
    RequestTarget = 0x00000004,
    Sign = 0x00000010,
    Seal = 0x00000020,
    Ntlm = 0x00000200,
    AlwaysSign = 0x00008000,
    ExtendedSessionSecurity = 0x00080000,
    TargetInfo = 0x00800000,
    Version = 0x02000000,
    Negotiate128 = 0x20000000,
    KeyExchange = 0x40000000,
    Negotiate56 = 0x80000000,
}

internal static class NtlmMessages
{
    internal const NtlmFlags ServerFlags =
        NtlmFlags.Unicode | NtlmFlags.RequestTarget | NtlmFlags.Sign | NtlmFlags.Seal | NtlmFlags.Ntlm |
        NtlmFlags.AlwaysSign | NtlmFlags.ExtendedSessionSecurity | NtlmFlags.TargetInfo |
        NtlmFlags.Version | NtlmFlags.Negotiate128 | NtlmFlags.KeyExchange;

    internal const NtlmFlags ClientFlags = (ServerFlags & ~NtlmFlags.Seal) | NtlmFlags.Negotiate56;

    internal const int NegotiateHeaderLength = 32;
    internal const int ChallengeHeaderLength = 56;
    internal const int AuthenticateHeaderLength = 88;

    internal const ushort AvEnd = 0;
    internal const ushort AvNetBiosComputerName = 1;
    internal const ushort AvFlags = 6;
    internal const ushort AvTimestamp = 7;
    internal const ushort AvTargetName = 9;
    internal const ushort AvChannelBindings = 10;
    internal const uint AvFlagMicPresent = 2;

    internal static ReadOnlySpan<byte> Signature => "NTLMSSP\0"u8;
    internal static ReadOnlySpan<byte> Version => [10, 0, 0, 0, 0, 0, 0, 15];

    internal static void WriteType(Span<byte> token, uint type)
    {
        Signature.CopyTo(token);
        BinaryPrimitives.WriteUInt32LittleEndian(token[8..], type);
    }

    internal static void CheckType(ReadOnlySpan<byte> token, uint type, int minimumLength)
    {
        if (token.Length < minimumLength || !token.StartsWith(Signature) ||
            BinaryPrimitives.ReadUInt32LittleEndian(token[8..]) != type)
        {
            throw new AuthenticationException("ntlmssp: invalid NTLM message");
        }
    }

    internal static ReadOnlySpan<byte> ReadField(
        ReadOnlySpan<byte> token,
        int fieldOffset,
        int minimumOffset,
        bool checkMaximumLength = true)
    {
        ReadOnlySpan<byte> field = token[fieldOffset..];
        int length = BinaryPrimitives.ReadUInt16LittleEndian(field);
        if (checkMaximumLength && BinaryPrimitives.ReadUInt16LittleEndian(field[2..]) < length)
            throw new AuthenticationException("ntlmssp: inconsistent security buffer length");

        if (length == 0)
            return default;

        uint offset = BinaryPrimitives.ReadUInt32LittleEndian(field[4..]);
        if (offset < minimumOffset || offset > token.Length || length > token.Length - (int)offset)
            throw new AuthenticationException("ntlmssp: invalid security buffer range");
        return token.Slice((int)offset, length);
    }

    internal static void WriteField(Span<byte> token, int fieldOffset, int valueOffset, int length)
    {
        if (length > ushort.MaxValue)
            throw new AuthenticationException("ntlmssp: security buffer exceeds 65535 bytes");

        Span<byte> field = token[fieldOffset..];
        BinaryPrimitives.WriteUInt16LittleEndian(field, (ushort)length);
        BinaryPrimitives.WriteUInt16LittleEndian(field[2..], (ushort)length);
        BinaryPrimitives.WriteUInt32LittleEndian(field[4..], (uint)valueOffset);
    }

    internal static void AppendField(Span<byte> token, int fieldOffset, ref int valueOffset, ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
            return;
        WriteField(token, fieldOffset, valueOffset, value.Length);
        value.CopyTo(token[valueOffset..]);
        valueOffset += value.Length;
    }

    internal static Dictionary<ushort, Range> ReadAvPairs(ReadOnlySpan<byte> bytes, bool allowReservedTail = false)
    {
        var positions = new Dictionary<ushort, Range>();
        for (int offset = 0; offset <= bytes.Length - 4;)
        {
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(bytes[offset..]);
            ushort length = BinaryPrimitives.ReadUInt16LittleEndian(bytes[(offset + 2)..]);
            offset += 4;
            if (length > bytes.Length - offset)
                break;
            if (type == AvEnd)
            {
                bool hasReservedTail = allowReservedTail && bytes.Length - offset == 4 &&
                    BinaryPrimitives.ReadUInt32LittleEndian(bytes[offset..]) == 0;
                if (length == 0 && (offset == bytes.Length || hasReservedTail))
                    return positions;
                break;
            }
            positions[type] = offset..(offset + length);
            offset += length;
        }

        throw new AuthenticationException("ntlmssp: invalid target info AV pairs");
    }

    internal static int WriteAvPair(Span<byte> destination, ushort type, ReadOnlySpan<byte> data)
    {
        BinaryPrimitives.WriteUInt16LittleEndian(destination, type);
        BinaryPrimitives.WriteUInt16LittleEndian(destination[2..], checked((ushort)data.Length));
        data.CopyTo(destination[4..]);
        return 4 + data.Length;
    }
}
