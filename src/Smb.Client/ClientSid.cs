using System.Globalization;
using System.Text;
using static Smb.Client.ClientMetadataWire;
using static Smb.Client.ClientWire;

namespace Smb.Client;

internal readonly record struct ClientSid(byte Revision, ulong IdentifierAuthority, ReadOnlyMemory<uint> SubAuthority)
{
    internal int Size => checked(8 + SubAuthority.Length * 4);

    internal void Encode(Span<byte> bytes)
    {
        bytes[0] = Revision;
        bytes[1] = (byte)SubAuthority.Length;

        // The reference writes bits 48 through 8 and omits the low authority byte.
        for (int i = 0; i < 6; i++)
            bytes[2 + i] = (byte)(IdentifierAuthority >> (8 * (6 - i)));

        for (int i = 0; i < SubAuthority.Length; i++)
            Put32(bytes[(8 + i * 4)..], SubAuthority.Span[i]);
    }

    internal static ClientSid Decode(ReadOnlySpan<byte> bytes)
    {
        Need(bytes, 8, "SID");
        int count = bytes[1];
        Need(bytes, 8 + count * 4, "SID");

        ulong identifierAuthority = 0;
        foreach (byte field in bytes[2..8])
            identifierAuthority = (identifierAuthority << 8) | field;

        var subAuthority = new uint[count];
        for (int i = 0; i < count; i++)
            subAuthority[i] = U32(bytes[(8 + i * 4)..]);

        return new(bytes[0], identifierAuthority, subAuthority);
    }

    public override string ToString()
    {
        string authority = IdentifierAuthority < (1UL << 32)
            ? IdentifierAuthority.ToString(CultureInfo.InvariantCulture)
            : "0x" + IdentifierAuthority.ToString("x", CultureInfo.InvariantCulture);
        var text = new StringBuilder($"S-{Revision}-{authority}");
        foreach (uint subAuthority in SubAuthority.Span)
            text.Append('-').Append(subAuthority.ToString(CultureInfo.InvariantCulture));

        return text.ToString();
    }
}
