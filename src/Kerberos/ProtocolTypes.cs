using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;

namespace Smb.Kerberos;

public enum EncryptionType
{
    Des3CbcSha1 = 16,
    Aes128CtsHmacSha1 = 17,
    Aes256CtsHmacSha1 = 18,
    Aes128CtsHmacSha256 = 19,
    Aes256CtsHmacSha384 = 20,
    Rc4Hmac = 23,
    Rc4HmacExport = 24
}

public enum PrincipalNameType
{
    Unknown = 0,
    Principal = 1,
    ServiceInstance = 2,
    ServiceHost = 3,
    ServiceXHost = 4,
    UniqueId = 5,
    X500 = 6,
    Smtp = 7,
    Enterprise = 10,
    WellKnown = 11
}

public enum KerberosErrorCode
{
    None = 0,
    ClientPrincipalUnknown = 6,
    ServicePrincipalUnknown = 7,
    EncryptionTypeUnsupported = 14,
    PreauthenticationFailed = 24,
    PreauthenticationRequired = 25,
    BadIntegrity = 31,
    TicketExpired = 32,
    TicketNotYetValid = 33,
    Repeat = 34,
    BadMatch = 36,
    ClockSkew = 37,
    BadAddress = 38,
    BadVersion = 39,
    MessageType = 40,
    NoKey = 45,
    ResponseTooBig = 52,
    Generic = 60,
    WrongRealm = 68
}

public sealed class KerberosException : Exception
{
    public KerberosException(KerberosErrorCode code, string message, Exception? innerException = null)
        : base(message, innerException) => Code = code;

    public KerberosErrorCode Code { get; }
    public KerberosErrorMessage? ProtocolError { get; init; }
}

public sealed record PrincipalName(PrincipalNameType Type, IReadOnlyList<string> Components)
{
    public PrincipalName(PrincipalNameType type, string principal)
        : this(type, principal.Split('/')) { }

    public static (PrincipalName Name, string Realm) Parse(string principal)
    {
        int at = principal.LastIndexOf('@');
        return at < 0
            ? (new(PrincipalNameType.Principal, principal), string.Empty)
            : (new(PrincipalNameType.Principal, principal[..at]), principal[(at + 1)..]);
    }

    public bool Matches(PrincipalName other) => Components.SequenceEqual(other.Components, StringComparer.Ordinal);

    public string GetSalt(string realm) => realm + string.Concat(Components);

    public override string ToString() => string.Join('/', Components);

    internal static PrincipalName Read(AsnReader parent)
    {
        AsnReader sequence = parent.ReadSequence();
        PrincipalNameType type = (PrincipalNameType)KerberosAsn.ReadInt(sequence, 0);
        AsnReader field = KerberosAsn.ReadField(sequence, 1);
        AsnReader names = field.ReadSequence();
        var components = new List<string>();
        while (names.HasData)
            components.Add(KerberosAsn.ReadString(names));
        field.ThrowIfNotEmpty();
        sequence.ThrowIfNotEmpty();
        return new(type, components.AsReadOnly());
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, (int)Type);
            using (writer.PushSequence(KerberosAsn.Context(1)))
            using (writer.PushSequence())
                foreach (string name in Components)
                    KerberosAsn.WriteString(writer, name);
        }
    }
}

public sealed record EncryptionKey(EncryptionType Type, byte[] Value)
{
    public static EncryptionKey Generate(EncryptionType type) => KerberosCryptography.GenerateKey(type);

    internal static EncryptionKey Read(AsnReader parent)
    {
        AsnReader sequence = parent.ReadSequence();
        var key = new EncryptionKey((EncryptionType)KerberosAsn.ReadInt(sequence, 0), KerberosAsn.ReadOctets(sequence, 1));
        sequence.ThrowIfNotEmpty();
        return key;
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, (int)Type);
            KerberosAsn.WriteOctets(writer, 1, Value);
        }
    }
}

public sealed record EncryptedData(EncryptionType Type, uint KeyVersion, byte[] Cipher)
{
    internal static EncryptedData Read(AsnReader parent)
    {
        AsnReader sequence = parent.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(sequence, 0);
        uint version = KerberosAsn.HasField(sequence, 1) ? KerberosAsn.ReadUInt(sequence, 1) : 0;
        byte[] cipher = KerberosAsn.ReadOctets(sequence, 2);
        sequence.ThrowIfNotEmpty();
        return new(type, version, cipher);
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, (int)Type);
            if (KeyVersion != 0)
                KerberosAsn.WriteInt(writer, 1, KeyVersion);
            KerberosAsn.WriteOctets(writer, 2, Cipher);
        }
    }
}

public sealed record KerberosChecksum(int Type, byte[] Value)
{
    internal static KerberosChecksum Read(AsnReader parent)
    {
        AsnReader sequence = parent.ReadSequence();
        var checksum = new KerberosChecksum(KerberosAsn.ReadInt(sequence, 0), KerberosAsn.ReadOctets(sequence, 1));
        sequence.ThrowIfNotEmpty();
        return checksum;
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, Type);
            KerberosAsn.WriteOctets(writer, 1, Value);
        }
    }
}

public sealed record HostAddress(int Type, byte[] Address)
{
    public static HostAddress FromIpAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        byte[] bytes = address.GetAddressBytes();
        return new(bytes.Length == 4 ? 2 : 24, bytes);
    }

    public bool Matches(HostAddress other) => Type == other.Type && Address.AsSpan().SequenceEqual(other.Address);

    internal static HostAddress Read(AsnReader parent)
    {
        AsnReader entry = parent.ReadSequence();
        var result = new HostAddress(KerberosAsn.ReadInt(entry, 0), KerberosAsn.ReadOctets(entry, 1));
        entry.ThrowIfNotEmpty();
        return result;
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, Type);
            KerberosAsn.WriteOctets(writer, 1, Address);
        }
    }

    internal static IReadOnlyList<HostAddress> ReadSequence(AsnReader parent)
    {
        var addresses = new List<HostAddress>();
        AsnReader sequence = parent.ReadSequence();
        while (sequence.HasData)
            addresses.Add(Read(sequence));
        return addresses.AsReadOnly();
    }

    internal static void WriteSequence(AsnWriter writer, IReadOnlyList<HostAddress> addresses)
    {
        using (writer.PushSequence())
            foreach (HostAddress address in addresses)
                address.Write(writer);
    }

}

public sealed record AuthorizationData(int Type, byte[] Data)
{
    public static IReadOnlyList<AuthorizationData> Decode(ReadOnlyMemory<byte> encoding)
        => ReadSequence(new(encoding, AsnEncodingRules.DER));

    internal static IReadOnlyList<AuthorizationData> ReadSequence(AsnReader parent)
    {
        var items = new List<AuthorizationData>();
        AsnReader sequence = parent.ReadSequence();
        while (sequence.HasData)
        {
            AsnReader entry = sequence.ReadSequence();
            items.Add(new(KerberosAsn.ReadInt(entry, 0), KerberosAsn.ReadOctets(entry, 1)));
            entry.ThrowIfNotEmpty();
        }
        return items.AsReadOnly();
    }

    internal static void WriteSequence(AsnWriter writer, IReadOnlyList<AuthorizationData> data)
    {
        using (writer.PushSequence())
        foreach (AuthorizationData item in data)
        {
            using (writer.PushSequence())
            {
                KerberosAsn.WriteInt(writer, 0, item.Type);
                KerberosAsn.WriteOctets(writer, 1, item.Data);
            }
        }
    }
}

public readonly record struct KerberosFlags(uint Value)
{
    public bool IsSet(int index) => index is >= 0 and < 32 && (Value & (0x8000_0000u >> index)) != 0;

    public KerberosFlags With(int index, bool set = true)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, 32);
        uint mask = 0x8000_0000u >> index;
        return new(set ? Value | mask : Value & ~mask);
    }
}
