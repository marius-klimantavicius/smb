using System.Globalization;
using System.Text;
using static Smb.Client.ClientMetadataWire;
using static Smb.Client.ClientWire;

namespace Smb.Client;

internal readonly record struct ClientSid
{
    public byte Revision { get; init; }
    public ulong IdentifierAuthority { get; init; }
    public ReadOnlyMemory<uint> SubAuthority { get; init; }

    internal int Size => checked(8 + SubAuthority.Length * 4);

    public ClientSid(byte Revision, ulong IdentifierAuthority, ReadOnlyMemory<uint> SubAuthority)
    {
        this.Revision = Revision;
        this.IdentifierAuthority = IdentifierAuthority;
        this.SubAuthority = SubAuthority;
    }

    public void Deconstruct(out byte Revision, out ulong IdentifierAuthority, out ReadOnlyMemory<uint> SubAuthority)
    {
        Revision = this.Revision;
        IdentifierAuthority = this.IdentifierAuthority;
        SubAuthority = this.SubAuthority;
    }

    public override string ToString()
    {
        var authority = IdentifierAuthority < (1UL << 32)
            ? IdentifierAuthority.ToString(CultureInfo.InvariantCulture)
            : "0x" + IdentifierAuthority.ToString("x", CultureInfo.InvariantCulture);
        var text = new StringBuilder($"S-{Revision}-{authority}");
        foreach (var subAuthority in SubAuthority.Span)
            text.Append('-').Append(subAuthority.ToString(CultureInfo.InvariantCulture));

        return text.ToString();
    }

    internal void Encode(Span<byte> bytes)
    {
        bytes[0] = Revision;
        bytes[1] = (byte)SubAuthority.Length;

        // The reference writes bits 48 through 8 and omits the low authority byte.
        for (var i = 0; i < 6; i++)
            bytes[2 + i] = (byte)(IdentifierAuthority >> (8 * (6 - i)));

        for (var i = 0; i < SubAuthority.Length; i++)
            Put32(bytes[(8 + i * 4)..], SubAuthority.Span[i]);
    }

    internal static ClientSid Decode(ReadOnlySpan<byte> bytes)
    {
        Need(bytes, 8, "SID");
        int count = bytes[1];
        Need(bytes, 8 + count * 4, "SID");

        ulong identifierAuthority = 0;
        foreach (var field in bytes[2..8])
            identifierAuthority = (identifierAuthority << 8) | field;

        var subAuthority = new uint[count];
        for (var i = 0; i < count; i++)
            subAuthority[i] = U32(bytes[(8 + i * 4)..]);

        return new ClientSid(bytes[0], identifierAuthority, subAuthority);
    }
}
