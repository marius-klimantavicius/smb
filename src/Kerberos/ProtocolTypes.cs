using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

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

    public static PrincipalName Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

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

public sealed record EncryptionKey(EncryptionType Type, [property: JsonIgnore] byte[] Value)
{
    /// <inheritdoc cref="Generate(IEncryptionType)"/>
    public static EncryptionKey Generate(EncryptionType type) => Generate(KerberosCryptography.GetProfile(type));

    /// <summary>Creates a key by sampling <see cref="IEncryptionType.ReportedKeySize"/> cryptographically random bytes.</summary>
    /// <remarks>Use <see cref="KerberosCryptography.GenerateKey(IEncryptionType)"/> to generate a protocol key.</remarks>
    public static EncryptionKey Generate(IEncryptionType profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return new(profile.Type, RandomNumberGenerator.GetBytes(profile.ReportedKeySize));
    }

    public static EncryptionKey Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    internal static EncryptionKey Read(AsnReader parent)
    {
        var (type, bytes) = ReadValue(parent);
        return new(type, bytes.ToArray());
    }

    internal static (EncryptionType Type, ReadOnlyMemory<byte> Value) ReadValue(AsnReader parent)
    {
        AsnReader sequence = parent.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(sequence, 0);
        AsnReader value = KerberosAsn.ReadField(sequence, 1);
        sequence.ThrowIfNotEmpty();
        if (!value.TryReadPrimitiveOctetString(out ReadOnlyMemory<byte> bytes))
            throw new AsnContentException("Expected the encryption key as a primitive octet string.");
        value.ThrowIfNotEmpty();
        return (type, bytes);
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
    private long? SignedKeyVersion { get; init; }

    public static EncryptedData Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    internal static EncryptedData Read(AsnReader parent)
    {
        AsnReader sequence = parent.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(sequence, 0);
        long version = KerberosAsn.HasField(sequence, 1) ? KerberosAsn.ReadLong(sequence, 1) : 0;
        if (version is < int.MinValue or > uint.MaxValue)
            throw new AsnContentException("Invalid Kerberos key version.");
        byte[] cipher = KerberosAsn.ReadOctets(sequence, 2);
        sequence.ThrowIfNotEmpty();
        return new(type, unchecked((uint)version), cipher) { SignedKeyVersion = version < 0 ? version : null };
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, (int)Type);
            if (KeyVersion != 0)
                KerberosAsn.WriteInt(writer, 1,
                    SignedKeyVersion is long signed && unchecked((uint)signed) == KeyVersion ? signed : KeyVersion);
            KerberosAsn.WriteOctets(writer, 2, Cipher);
        }
    }
}

public sealed record KerberosChecksum(int Type, byte[] Value)
{
    public static KerberosChecksum Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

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
    /// <summary>Parses an IP literal followed by a port field whose value is ignored.</summary>
    public static HostAddress Parse(string endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ReadOnlySpan<char> text = endpoint.AsSpan();
        int separator = text.LastIndexOf(':');
        if (separator < 0 || text[(separator + 1)..].IndexOfAny('[', ']') >= 0)
            throw new FormatException("A Kerberos host address must be an IP endpoint.");

        ReadOnlySpan<char> host = text[..separator];
        if (host.StartsWith("[", StringComparison.Ordinal) && host.EndsWith("]", StringComparison.Ordinal))
            host = host[1..^1];
        else if (host.Contains(':'))
            throw new FormatException("A Kerberos host address must be an IP endpoint.");

        IPAddress address = ParseIpLiteral(host)
            ?? throw new FormatException("A Kerberos host address must be an IP endpoint.");
        return FromIpAddress(address);
    }

    internal static IPAddress? ParseIpLiteral(ReadOnlySpan<char> text)
    {
        if (text.IndexOfAnyExcept("0123456789ABCDEFabcdef:.") >= 0 || !IPAddress.TryParse(text, out IPAddress? address))
            return null;

        int colon = text.LastIndexOf(':');
        if (colon >= 0 && !text.Contains('.'))
            return address;

        // IPAddress also accepts packed, abbreviated, hexadecimal and octal IPv4.
        return text[(colon + 1)..].SequenceEqual(address.MapToIPv4().ToString()) ? address : null;
    }

    public static HostAddress Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    /// <summary>Decodes a DER HostAddresses sequence in wire order.</summary>
    public static IReadOnlyList<HostAddress> DecodeSequence(ReadOnlyMemory<byte> encoding)
        => KerberosAsn.Decode(encoding, ReadSequence);

    internal static IReadOnlyList<HostAddress>? ReadOptionalSequence(AsnReader reader, int tag)
        => KerberosAsn.HasField(reader, tag) ? KerberosAsn.Read(reader, tag, ReadSequence) : null;

    /// <summary>Encodes a DER HostAddresses sequence. A null or empty list yields an empty sequence.</summary>
    public static byte[] EncodeSequence(IReadOnlyList<HostAddress>? addresses)
        => KerberosAsn.Encode(writer => WriteSequence(writer, addresses ?? []));

    /// <summary>Converts an IP address. A null address yields an IPv6 type with an empty payload.</summary>
    public static HostAddress FromIpAddress(IPAddress? address)
    {
        if (address is null)
            return new(KerberosIana.AddressType.IPv6, []);
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        byte[] bytes = address.GetAddressBytes();
        return new(bytes.Length == 4 ? KerberosIana.AddressType.IPv4 : KerberosIana.AddressType.IPv6, bytes);
    }

    public static IReadOnlyList<HostAddress> FromIpAddresses(IEnumerable<IPAddress?> addresses)
        => addresses.Select(FromIpAddress).ToArray();

    public IPAddress ToIpAddress() => (Type, Address.Length) switch
    {
        (2, 4) or (24, 16) => new(Address),
        _ => throw new FormatException("The Kerberos host address is not a valid IPv4 or IPv6 address.")
    };

    /// <summary>Decodes the leading legacy ASN.1 OCTET STRING as UTF-8 text.</summary>
    public string GetAddress() => Encoding.UTF8.GetString(GetAddressBytes());

    /// <summary>Returns the payload bytes of the leading legacy ASN.1 OCTET STRING.</summary>
    public byte[] GetAddressBytes() => new AsnReader(Address, AsnEncodingRules.DER).ReadOctetString();

    public static IReadOnlyList<HostAddress> GetLocalAddresses()
    {
        var addresses = new List<HostAddress>();
        foreach (NetworkInterface network in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (network.NetworkInterfaceType == NetworkInterfaceType.Loopback || !IsInterfaceUp(network))
                continue;

            UnicastIPAddressInformationCollection unicast;
            try
            {
                unicast = network.GetIPProperties().UnicastAddresses;
            }
            catch (NetworkInformationException)
            {
                continue;
            }

            foreach (UnicastIPAddressInformation address in unicast)
                addresses.Add(FromIpAddress(address.Address));
        }
        return addresses.ToArray();
    }

    private static bool IsInterfaceUp(NetworkInterface network)
    {
        if (OperatingSystem.IsLinux())
        {
            // Go checks IFF_UP even when the interface has no carrier.
            const uint interfaceUp = 0x1;
            try
            {
                ReadOnlySpan<char> flags = File.ReadAllText(Path.Combine("/sys/class/net", network.Name, "flags")).AsSpan().Trim();
                if (flags.StartsWith("0x", StringComparison.Ordinal) &&
                    uint.TryParse(flags[2..], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint value))
                    return (value & interfaceUp) != 0;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }

        return network.OperationalStatus == OperationalStatus.Up;
    }

    public bool Matches(HostAddress other) => Type == other.Type && Address.AsSpan().SequenceEqual(other.Address);

    public static bool Contains(IEnumerable<HostAddress> addresses, HostAddress address)
        => addresses.Any(candidate => candidate.Matches(address));

    /// <summary>Checks equal counts and requires every address in <paramref name="other"/> to occur in <paramref name="addresses"/>.</summary>
    public static bool ListsMatch(IReadOnlyList<HostAddress> addresses, IReadOnlyList<HostAddress> other)
        => addresses.Count == other.Count && other.All(address => Contains(addresses, address));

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
    /// <summary>Decodes a standalone DER authorization data entry.</summary>
    public static AuthorizationData DecodeEntry(ReadOnlyMemory<byte> encoding)
        => KerberosAsn.Decode(encoding, Read);

    /// <summary>Encodes this entry as a standalone DER value.</summary>
    public byte[] Encode() => KerberosAsn.Encode(Write);

    /// <summary>Decodes a DER sequence of authorization data entries.</summary>
    public static IReadOnlyList<AuthorizationData> Decode(ReadOnlyMemory<byte> encoding)
        => KerberosAsn.Decode(encoding, ReadSequence);

    public static byte[] EncodeSequence(IReadOnlyList<AuthorizationData> entries)
        => KerberosAsn.Encode(writer => WriteSequence(writer, entries));

    private static AuthorizationData Read(AsnReader parent)
    {
        var (type, value) = ReadValue(parent);
        return new(type, value.ToArray());
    }

    private static (int Type, ReadOnlyMemory<byte> Data) ReadValue(AsnReader parent)
    {
        AsnReader entry = parent.ReadSequence();
        int type = KerberosAsn.ReadInt(entry, 0);
        AsnReader value = KerberosAsn.ReadField(entry, 1);
        if (!value.TryReadPrimitiveOctetString(out ReadOnlyMemory<byte> bytes))
            throw new AsnContentException("Expected a primitive authorization data octet string.");
        value.ThrowIfNotEmpty();
        entry.ThrowIfNotEmpty();
        return (type, bytes);
    }

    private void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, Type);
            KerberosAsn.WriteOctets(writer, 1, Data);
        }
    }

    internal static IReadOnlyList<AuthorizationData> ReadSequence(AsnReader parent)
        => ReadEntries(parent.ReadSequence());

    internal static IReadOnlyList<AuthorizationData> ReadEntries(AsnReader sequence)
    {
        var items = new List<AuthorizationData>();
        while (sequence.HasData)
            items.Add(Read(sequence));
        return items.AsReadOnly();
    }

    internal static IReadOnlyList<int> ReadTypes(AsnReader sequence)
    {
        var types = new List<int>();
        while (sequence.HasData)
            types.Add(ReadValue(sequence).Type);
        return types.AsReadOnly();
    }

    internal static void WriteSequence(AsnWriter writer, IReadOnlyList<AuthorizationData> data)
    {
        using (writer.PushSequence())
            foreach (AuthorizationData item in data)
                item.Write(writer);
    }
}

/// <summary>A Kerberos bit string whose first 32 bits are exposed as an unsigned integer.</summary>
public readonly record struct KerberosFlags(uint Value)
{
    private const int StandardBitLength = 32;
    private readonly byte[]? extension;
    private readonly int extendedBitLength;

    /// <summary>Gets the length of the bit string, including any extension bits.</summary>
    public int BitLength => extension is null ? StandardBitLength : extendedBitLength;

    internal int ByteLength => sizeof(uint) + (extension?.Length ?? 0);

    /// <summary>Copies a bit string in ASN.1 bit order and zero-extends shorter values to 32 bits.</summary>
    public KerberosFlags(ReadOnlySpan<byte> bytes, int bitLength) : this(ReadValue(bytes))
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bitLength);
        if (bytes.Length != (bitLength + 7L) / 8)
            throw new ArgumentException("The byte count must match the bit length.", nameof(bytes));
        int unusedBits = (8 - bitLength % 8) % 8;
        if (unusedBits != 0 && (bytes[^1] & ((1 << unusedBits) - 1)) != 0)
            throw new ArgumentException("Unused bits must be zero.", nameof(bytes));
        if (bitLength > StandardBitLength)
        {
            extension = bytes[sizeof(uint)..].ToArray();
            extendedBitLength = bitLength;
        }
    }

    private KerberosFlags(uint value, byte[] extension, int bitLength) : this(value)
    {
        this.extension = extension;
        extendedBitLength = bitLength;
    }

    /// <summary>Returns a copy of the bytes in ASN.1 bit order with zero padding in the final byte.</summary>
    public byte[] ToByteArray()
    {
        byte[] bytes = new byte[ByteLength];
        CopyTo(bytes);
        return bytes;
    }

    internal void CopyTo(Span<byte> bytes)
    {
        BinaryPrimitives.WriteUInt32BigEndian(bytes, Value);
        extension.AsSpan().CopyTo(bytes[sizeof(uint)..]);
    }

    public bool IsSet(int index)
    {
        if (index < 0 || index >= BitLength)
            return false;

        return index < StandardBitLength
            ? (Value & (0x8000_0000u >> index)) != 0
            : (extension![(index - StandardBitLength) / 8] & (0x80 >> (index % 8))) != 0;
    }

    public KerberosFlags With(int index, bool set = true) => WithFlags([index], set);

    /// <summary>Returns the flags with all selected ASN.1 bit indices set.</summary>
    /// <exception cref="ArgumentOutOfRangeException">An index is outside the bit string.</exception>
    public KerberosFlags SetFlags(params ReadOnlySpan<int> indices) => WithFlags(indices, set: true);

    /// <summary>Returns the flags with all selected ASN.1 bit indices cleared.</summary>
    /// <exception cref="ArgumentOutOfRangeException">An index is outside the bit string.</exception>
    public KerberosFlags UnsetFlags(params ReadOnlySpan<int> indices) => WithFlags(indices, set: false);

    private KerberosFlags WithFlags(ReadOnlySpan<int> indices, bool set)
    {
        uint value = Value;
        int bitLength = BitLength;
        byte[]? editedExtension = null;

        foreach (int index in indices)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(index);
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, bitLength);
            if (index < StandardBitLength)
            {
                uint mask = 0x8000_0000u >> index;
                value = set ? value | mask : value & ~mask;
            }
            else
            {
                editedExtension ??= extension!.ToArray();
                int offset = (index - StandardBitLength) / 8;
                int mask = 0x80 >> (index % 8);
                editedExtension[offset] = (byte)(set ? editedExtension[offset] | mask : editedExtension[offset] & ~mask);
            }
        }

        return editedExtension is null ? this with { Value = value } : new(value, editedExtension, bitLength);
    }

    public bool Equals(KerberosFlags other)
        => Value == other.Value && extendedBitLength == other.extendedBitLength &&
           extension.AsSpan().SequenceEqual(other.extension);

    public override int GetHashCode()
    {
        if (extension is null)
            return Value.GetHashCode();

        var hash = new HashCode();
        hash.Add(Value);
        hash.Add(extendedBitLength);
        hash.AddBytes(extension);
        return hash.ToHashCode();
    }

    private static uint ReadValue(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length >= sizeof(uint))
            return BinaryPrimitives.ReadUInt32BigEndian(bytes);

        Span<byte> padded = stackalloc byte[sizeof(uint)];
        padded.Clear();
        bytes.CopyTo(padded);
        return BinaryPrimitives.ReadUInt32BigEndian(padded);
    }
}

public sealed record KerberosTypedData(int Type, byte[]? Data)
{
    public static IReadOnlyList<KerberosTypedData> DecodeSequence(ReadOnlyMemory<byte> encoding)
    {
        var result = new List<KerberosTypedData>();
        var parent = new AsnReader(encoding, AsnEncodingRules.DER);
        AsnReader sequence = parent.ReadSequence();
        while (sequence.HasData)
        {
            AsnReader item = sequence.ReadSequence();
            int type = KerberosAsn.ReadInt(item, 0);
            byte[]? data = KerberosAsn.HasField(item, 1) ? KerberosAsn.ReadOctets(item, 1) : null;
            item.ThrowIfNotEmpty();
            result.Add(new(type, data));
        }
        parent.ThrowIfNotEmpty();
        return result.AsReadOnly();
    }

    public static byte[] EncodeSequence(IReadOnlyList<KerberosTypedData> data)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
            foreach (KerberosTypedData element in data)
                using (writer.PushSequence())
                {
                    KerberosAsn.WriteInt(writer, 0, element.Type);
                    if (element.Data is not null)
                        KerberosAsn.WriteOctets(writer, 1, element.Data);
                }
        return writer.Encode();
    }
}

public sealed record KdcIssuedAuthorizationData(KerberosChecksum Checksum, IReadOnlyList<AuthorizationData> Entries)
{
    public string? IssuerRealm { get; init; }
    public PrincipalName? Issuer { get; init; }

    public static KdcIssuedAuthorizationData Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, parent =>
    {
        AsnReader reader = parent.ReadSequence();
        var checksum = KerberosAsn.Read(reader, 0, KerberosChecksum.Read);
        string? realm = KerberosAsn.HasField(reader, 1) ? KerberosAsn.ReadString(reader, 1) : null;
        var name = KdcRequestBody.ReadOptionalPrincipal(reader, 2);
        var entries = KerberosAsn.Read(reader, 3, AuthorizationData.ReadSequence);
        reader.ThrowIfNotEmpty();
        return new KdcIssuedAuthorizationData(checksum, entries) { IssuerRealm = realm, Issuer = name };
    });

    public byte[] Encode() => KerberosAsn.Encode(writer =>
    {
        using (writer.PushSequence())
        {
            KerberosAsn.Write(writer, 0, Checksum.Write);
            if (IssuerRealm is not null)
                KerberosAsn.WriteString(writer, 1, IssuerRealm);
            if (Issuer is not null)
                KerberosAsn.Write(writer, 2, Issuer.Write);
            KerberosAsn.Write(writer, 3, field => AuthorizationData.WriteSequence(field, Entries));
        }
    });
}

public sealed record ConditionalAuthorizationData(int ConditionCount, IReadOnlyList<AuthorizationData> Entries)
{
    public static ConditionalAuthorizationData Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, parent =>
    {
        AsnReader reader = parent.ReadSequence();
        int count = KerberosAsn.ReadInt(reader, 0);
        var entries = KerberosAsn.Read(reader, 1, AuthorizationData.ReadSequence);
        reader.ThrowIfNotEmpty();
        return new ConditionalAuthorizationData(count, entries);
    });

    public byte[] Encode() => KerberosAsn.Encode(writer =>
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, ConditionCount);
            KerberosAsn.Write(writer, 1, field => AuthorizationData.WriteSequence(field, Entries));
        }
    });
}
