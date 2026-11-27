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
    public KerberosErrorCode Code { get; }
    public KerberosErrorMessage? ProtocolError { get; init; }

    public KerberosException(KerberosErrorCode code, string message, Exception? innerException = null)
        : base(message, innerException) => Code = code;
}

public sealed record PrincipalName
{
    public PrincipalNameType Type { get; init; }
    public IReadOnlyList<string> Components { get; init; }

    public PrincipalName(PrincipalNameType Type, IReadOnlyList<string> Components)
    {
        this.Type = Type;
        this.Components = Components;
    }

    public PrincipalName(PrincipalNameType type, string principal)
        : this(type, principal.Split('/')) { }

    public void Deconstruct(out PrincipalNameType Type, out IReadOnlyList<string> Components)
    {
        Type = this.Type;
        Components = this.Components;
    }

    public static (PrincipalName Name, string Realm) Parse(string principal)
    {
        var at = principal.LastIndexOf('@');
        return at < 0
            ? (new PrincipalName(PrincipalNameType.Principal, principal), string.Empty)
            : (new PrincipalName(PrincipalNameType.Principal, principal[..at]), principal[(at + 1)..]);
    }

    public bool Matches(PrincipalName other) => Components.SequenceEqual(other.Components, StringComparer.Ordinal);

    public string GetSalt(string realm) => realm + string.Concat(Components);

    public override string ToString() => string.Join('/', Components);

    public static PrincipalName Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    internal static PrincipalName Read(AsnReader parent)
    {
        var sequence = parent.ReadSequence();
        var type = (PrincipalNameType)KerberosAsn.ReadInt(sequence, 0);
        var field = KerberosAsn.ReadField(sequence, 1);
        var names = field.ReadSequence();
        var components = new List<string>();
        while (names.HasData)
            components.Add(KerberosAsn.ReadString(names));
        field.ThrowIfNotEmpty();
        sequence.ThrowIfNotEmpty();
        return new PrincipalName(type, components.AsReadOnly());
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, (int)Type);
            using (writer.PushSequence(KerberosAsn.Context(1)))
            using (writer.PushSequence())
                foreach (var name in Components)
                    KerberosAsn.WriteString(writer, name);
        }
    }
}

public sealed record EncryptionKey
{
    public EncryptionType Type { get; init; }
    [JsonIgnore]
    public byte[] Value { get; init; }

    public EncryptionKey(EncryptionType Type, byte[] Value)
    {
        this.Type = Type;
        this.Value = Value;
    }

    public void Deconstruct(out EncryptionType Type, out byte[] Value)
    {
        Type = this.Type;
        Value = this.Value;
    }

    /// <inheritdoc cref="Generate(IEncryptionType)"/>
    public static EncryptionKey Generate(EncryptionType type) => Generate(KerberosCryptography.GetProfile(type));

    /// <summary>Creates a key by sampling <see cref="IEncryptionType.ReportedKeySize"/> cryptographically random bytes.</summary>
    /// <remarks>Use <see cref="KerberosCryptography.GenerateKey(IEncryptionType)"/> to generate a protocol key.</remarks>
    public static EncryptionKey Generate(IEncryptionType profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return new EncryptionKey(profile.Type, RandomNumberGenerator.GetBytes(profile.ReportedKeySize));
    }

    public static EncryptionKey Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    internal static EncryptionKey Read(AsnReader parent)
    {
        var (type, bytes) = ReadValue(parent);
        return new EncryptionKey(type, bytes.ToArray());
    }

    internal static (EncryptionType Type, ReadOnlyMemory<byte> Value) ReadValue(AsnReader parent)
    {
        var sequence = parent.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(sequence, 0);
        var value = KerberosAsn.ReadField(sequence, 1);
        sequence.ThrowIfNotEmpty();
        if (!value.TryReadPrimitiveOctetString(out var bytes))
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

public sealed record EncryptedData
{
    private long? SignedKeyVersion { get; init; }

    public EncryptionType Type { get; init; }
    public uint KeyVersion { get; init; }
    public byte[] Cipher { get; init; }

    public EncryptedData(EncryptionType Type, uint KeyVersion, byte[] Cipher)
    {
        this.Type = Type;
        this.KeyVersion = KeyVersion;
        this.Cipher = Cipher;
    }

    public void Deconstruct(out EncryptionType Type, out uint KeyVersion, out byte[] Cipher)
    {
        Type = this.Type;
        KeyVersion = this.KeyVersion;
        Cipher = this.Cipher;
    }

    public static EncryptedData Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    internal static EncryptedData Read(AsnReader parent)
    {
        var sequence = parent.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(sequence, 0);
        var version = KerberosAsn.HasField(sequence, 1) ? KerberosAsn.ReadLong(sequence, 1) : 0;
        if (version is < int.MinValue or > uint.MaxValue)
            throw new AsnContentException("Invalid Kerberos key version.");
        var cipher = KerberosAsn.ReadOctets(sequence, 2);
        sequence.ThrowIfNotEmpty();
        return new EncryptedData(type, unchecked((uint)version), cipher) { SignedKeyVersion = version < 0 ? version : null };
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

public sealed record KerberosChecksum
{
    public int Type { get; init; }
    public byte[] Value { get; init; }

    public KerberosChecksum(int Type, byte[] Value)
    {
        this.Type = Type;
        this.Value = Value;
    }

    public void Deconstruct(out int Type, out byte[] Value)
    {
        Type = this.Type;
        Value = this.Value;
    }

    public static KerberosChecksum Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    internal static KerberosChecksum Read(AsnReader parent)
    {
        var sequence = parent.ReadSequence();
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

public sealed record HostAddress
{
    public int Type { get; init; }
    public byte[] Address { get; init; }

    public HostAddress(int Type, byte[] Address)
    {
        this.Type = Type;
        this.Address = Address;
    }

    public void Deconstruct(out int Type, out byte[] Address)
    {
        Type = this.Type;
        Address = this.Address;
    }

    /// <summary>Parses an IP literal followed by a port field whose value is ignored.</summary>
    public static HostAddress Parse(string endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        var text = endpoint.AsSpan();
        var separator = text.LastIndexOf(':');
        if (separator < 0 || text[(separator + 1)..].IndexOfAny('[', ']') >= 0)
            throw new FormatException("A Kerberos host address must be an IP endpoint.");

        var host = text[..separator];
        if (host.StartsWith("[", StringComparison.Ordinal) && host.EndsWith("]", StringComparison.Ordinal))
            host = host[1..^1];
        else if (host.Contains(':'))
            throw new FormatException("A Kerberos host address must be an IP endpoint.");

        var address = ParseIpLiteral(host)
            ?? throw new FormatException("A Kerberos host address must be an IP endpoint.");
        return FromIpAddress(address);
    }

    public static HostAddress Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    /// <summary>Decodes a DER HostAddresses sequence in wire order.</summary>
    public static IReadOnlyList<HostAddress> DecodeSequence(ReadOnlyMemory<byte> encoding)
        => KerberosAsn.Decode(encoding, ReadSequence);

    /// <summary>Encodes a DER HostAddresses sequence. A null or empty list yields an empty sequence.</summary>
    public static byte[] EncodeSequence(IReadOnlyList<HostAddress>? addresses)
        => KerberosAsn.Encode(writer => WriteSequence(writer, addresses ?? []));

    /// <summary>Converts an IP address. A null address yields an IPv6 type with an empty payload.</summary>
    public static HostAddress FromIpAddress(IPAddress? address)
    {
        if (address is null)
            return new HostAddress(KerberosIana.AddressType.IPv6, []);
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        var bytes = address.GetAddressBytes();
        return new HostAddress(bytes.Length == 4 ? KerberosIana.AddressType.IPv4 : KerberosIana.AddressType.IPv6, bytes);
    }

    public static IReadOnlyList<HostAddress> FromIpAddresses(IEnumerable<IPAddress?> addresses)
        => addresses.Select(FromIpAddress).ToArray();

    public IPAddress ToIpAddress() => (Type, Address.Length) switch
    {
        (2, 4) or (24, 16) => new IPAddress(Address),
        _ => throw new FormatException("The Kerberos host address is not a valid IPv4 or IPv6 address.")
    };

    /// <summary>Decodes the leading legacy ASN.1 OCTET STRING as UTF-8 text.</summary>
    public string GetAddress() => Encoding.UTF8.GetString(GetAddressBytes());

    /// <summary>Returns the payload bytes of the leading legacy ASN.1 OCTET STRING.</summary>
    public byte[] GetAddressBytes() => new AsnReader(Address, AsnEncodingRules.DER).ReadOctetString();

    public static IReadOnlyList<HostAddress> GetLocalAddresses()
    {
        var addresses = new List<HostAddress>();
        foreach (var network in NetworkInterface.GetAllNetworkInterfaces())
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

            foreach (var address in unicast)
                addresses.Add(FromIpAddress(address.Address));
        }
        return addresses.ToArray();
    }

    public bool Matches(HostAddress other) => Type == other.Type && Address.AsSpan().SequenceEqual(other.Address);

    public static bool Contains(IEnumerable<HostAddress> addresses, HostAddress address)
        => addresses.Any(candidate => candidate.Matches(address));

    /// <summary>Checks equal counts and requires every address in <paramref name="other"/> to occur in <paramref name="addresses"/>.</summary>
    public static bool ListsMatch(IReadOnlyList<HostAddress> addresses, IReadOnlyList<HostAddress> other)
        => addresses.Count == other.Count && other.All(address => Contains(addresses, address));

    internal static IPAddress? ParseIpLiteral(ReadOnlySpan<char> text)
    {
        if (text.IndexOfAnyExcept("0123456789ABCDEFabcdef:.") >= 0 || !IPAddress.TryParse(text, out var address))
            return null;

        var colon = text.LastIndexOf(':');
        if (colon >= 0 && !text.Contains('.'))
            return address;

        // IPAddress also accepts packed, abbreviated, hexadecimal and octal IPv4.
        return text[(colon + 1)..].SequenceEqual(address.MapToIPv4().ToString()) ? address : null;
    }

    internal static IReadOnlyList<HostAddress>? ReadOptionalSequence(AsnReader reader, int tag)
        => KerberosAsn.HasField(reader, tag) ? KerberosAsn.Read(reader, tag, ReadSequence) : null;

    internal static HostAddress Read(AsnReader parent)
    {
        var entry = parent.ReadSequence();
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
        var sequence = parent.ReadSequence();
        while (sequence.HasData)
            addresses.Add(Read(sequence));
        return addresses.AsReadOnly();
    }

    internal static void WriteSequence(AsnWriter writer, IReadOnlyList<HostAddress> addresses)
    {
        using (writer.PushSequence())
            foreach (var address in addresses)
                address.Write(writer);
    }

    private static bool IsInterfaceUp(NetworkInterface network)
    {
        if (OperatingSystem.IsLinux())
        {
            // Go checks IFF_UP even when the interface has no carrier.
            const uint interfaceUp = 0x1;
            try
            {
                var flags = File.ReadAllText(Path.Combine("/sys/class/net", network.Name, "flags")).AsSpan().Trim();
                if (flags.StartsWith("0x", StringComparison.Ordinal) &&
                    uint.TryParse(flags[2..], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value))
                    return (value & interfaceUp) != 0;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }

        return network.OperationalStatus == OperationalStatus.Up;
    }

}

public sealed record AuthorizationData
{
    public int Type { get; init; }
    public byte[] Data { get; init; }

    public AuthorizationData(int Type, byte[] Data)
    {
        this.Type = Type;
        this.Data = Data;
    }

    public void Deconstruct(out int Type, out byte[] Data)
    {
        Type = this.Type;
        Data = this.Data;
    }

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
            foreach (var item in data)
                item.Write(writer);
    }

    private static AuthorizationData Read(AsnReader parent)
    {
        var (type, value) = ReadValue(parent);
        return new AuthorizationData(type, value.ToArray());
    }

    private static (int Type, ReadOnlyMemory<byte> Data) ReadValue(AsnReader parent)
    {
        var entry = parent.ReadSequence();
        var type = KerberosAsn.ReadInt(entry, 0);
        var value = KerberosAsn.ReadField(entry, 1);
        if (!value.TryReadPrimitiveOctetString(out var bytes))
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
}

/// <summary>A Kerberos bit string whose first 32 bits are exposed as an unsigned integer.</summary>
public readonly record struct KerberosFlags
{
    private const int StandardBitLength = 32;

    private readonly uint _value;
    private readonly byte[]? _extension;
    private readonly int _extendedBitLength;

    public uint Value
    {
        get => _value;
        init => _value = value;
    }

    /// <summary>Gets the length of the bit string, including any extension bits.</summary>
    public int BitLength => _extension is null ? StandardBitLength : _extendedBitLength;

    internal int ByteLength => sizeof(uint) + (_extension?.Length ?? 0);

    public KerberosFlags(uint Value)
    {
        _value = Value;
    }

    /// <summary>Copies a bit string in ASN.1 bit order and zero-extends shorter values to 32 bits.</summary>
    public KerberosFlags(ReadOnlySpan<byte> bytes, int bitLength) : this(ReadValue(bytes))
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bitLength);
        if (bytes.Length != (bitLength + 7L) / 8)
            throw new ArgumentException("The byte count must match the bit length.", nameof(bytes));
        var unusedBits = (8 - bitLength % 8) % 8;
        if (unusedBits != 0 && (bytes[^1] & ((1 << unusedBits) - 1)) != 0)
            throw new ArgumentException("Unused bits must be zero.", nameof(bytes));
        if (bitLength > StandardBitLength)
        {
            _extension = bytes[sizeof(uint)..].ToArray();
            _extendedBitLength = bitLength;
        }
    }

    private KerberosFlags(uint value, byte[] extension, int bitLength) : this(value)
    {
        _extension = extension;
        _extendedBitLength = bitLength;
    }

    public void Deconstruct(out uint Value)
    {
        Value = this.Value;
    }

    /// <summary>Returns a copy of the bytes in ASN.1 bit order with zero padding in the final byte.</summary>
    public byte[] ToByteArray()
    {
        var bytes = new byte[ByteLength];
        CopyTo(bytes);
        return bytes;
    }

    public bool IsSet(int index)
    {
        if (index < 0 || index >= BitLength)
            return false;

        return index < StandardBitLength
            ? (Value & (0x8000_0000u >> index)) != 0
            : (_extension![(index - StandardBitLength) / 8] & (0x80 >> (index % 8))) != 0;
    }

    public KerberosFlags With(int index, bool set = true) => WithFlags([index], set);

    /// <summary>Returns the flags with all selected ASN.1 bit indices set.</summary>
    /// <exception cref="ArgumentOutOfRangeException">An index is outside the bit string.</exception>
    public KerberosFlags SetFlags(params ReadOnlySpan<int> indices) => WithFlags(indices, set: true);

    /// <summary>Returns the flags with all selected ASN.1 bit indices cleared.</summary>
    /// <exception cref="ArgumentOutOfRangeException">An index is outside the bit string.</exception>
    public KerberosFlags UnsetFlags(params ReadOnlySpan<int> indices) => WithFlags(indices, set: false);

    public bool Equals(KerberosFlags other)
        => Value == other.Value && _extendedBitLength == other._extendedBitLength &&
           _extension.AsSpan().SequenceEqual(other._extension);

    public override int GetHashCode()
    {
        if (_extension is null)
            return Value.GetHashCode();

        var hash = new HashCode();
        hash.Add(Value);
        hash.Add(_extendedBitLength);
        hash.AddBytes(_extension);
        return hash.ToHashCode();
    }

    internal void CopyTo(Span<byte> bytes)
    {
        BinaryPrimitives.WriteUInt32BigEndian(bytes, Value);
        _extension.AsSpan().CopyTo(bytes[sizeof(uint)..]);
    }

    private KerberosFlags WithFlags(ReadOnlySpan<int> indices, bool set)
    {
        var value = Value;
        var bitLength = BitLength;
        byte[]? editedExtension = null;

        foreach (var index in indices)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(index);
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, bitLength);
            if (index < StandardBitLength)
            {
                var mask = 0x8000_0000u >> index;
                value = set ? value | mask : value & ~mask;
            }
            else
            {
                editedExtension ??= _extension!.ToArray();
                var offset = (index - StandardBitLength) / 8;
                var mask = 0x80 >> (index % 8);
                editedExtension[offset] = (byte)(set ? editedExtension[offset] | mask : editedExtension[offset] & ~mask);
            }
        }

        return editedExtension is null ? this with { Value = value } : new(value, editedExtension, bitLength);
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

public sealed record KerberosTypedData
{
    public int Type { get; init; }
    public byte[]? Data { get; init; }

    public KerberosTypedData(int Type, byte[]? Data)
    {
        this.Type = Type;
        this.Data = Data;
    }

    public void Deconstruct(out int Type, out byte[]? Data)
    {
        Type = this.Type;
        Data = this.Data;
    }

    public static IReadOnlyList<KerberosTypedData> DecodeSequence(ReadOnlyMemory<byte> encoding)
    {
        var result = new List<KerberosTypedData>();
        var parent = new AsnReader(encoding, AsnEncodingRules.DER);
        var sequence = parent.ReadSequence();
        while (sequence.HasData)
        {
            var item = sequence.ReadSequence();
            var type = KerberosAsn.ReadInt(item, 0);
            var data = KerberosAsn.HasField(item, 1) ? KerberosAsn.ReadOctets(item, 1) : null;
            item.ThrowIfNotEmpty();
            result.Add(new KerberosTypedData(type, data));
        }
        parent.ThrowIfNotEmpty();
        return result.AsReadOnly();
    }

    public static byte[] EncodeSequence(IReadOnlyList<KerberosTypedData> data)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
            foreach (var element in data)
                using (writer.PushSequence())
                {
                    KerberosAsn.WriteInt(writer, 0, element.Type);
                    if (element.Data is not null)
                        KerberosAsn.WriteOctets(writer, 1, element.Data);
                }
        return writer.Encode();
    }
}

public sealed record KdcIssuedAuthorizationData
{
    public KerberosChecksum Checksum { get; init; }
    public IReadOnlyList<AuthorizationData> Entries { get; init; }

    public string? IssuerRealm { get; init; }
    public PrincipalName? Issuer { get; init; }

    public KdcIssuedAuthorizationData(KerberosChecksum Checksum, IReadOnlyList<AuthorizationData> Entries)
    {
        this.Checksum = Checksum;
        this.Entries = Entries;
    }

    public void Deconstruct(out KerberosChecksum Checksum, out IReadOnlyList<AuthorizationData> Entries)
    {
        Checksum = this.Checksum;
        Entries = this.Entries;
    }

    public static KdcIssuedAuthorizationData Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, parent =>
    {
        var reader = parent.ReadSequence();
        var checksum = KerberosAsn.Read(reader, 0, KerberosChecksum.Read);
        var realm = KerberosAsn.HasField(reader, 1) ? KerberosAsn.ReadString(reader, 1) : null;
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

public sealed record ConditionalAuthorizationData
{
    public int ConditionCount { get; init; }
    public IReadOnlyList<AuthorizationData> Entries { get; init; }

    public ConditionalAuthorizationData(int ConditionCount, IReadOnlyList<AuthorizationData> Entries)
    {
        this.ConditionCount = ConditionCount;
        this.Entries = Entries;
    }

    public void Deconstruct(out int ConditionCount, out IReadOnlyList<AuthorizationData> Entries)
    {
        ConditionCount = this.ConditionCount;
        Entries = this.Entries;
    }

    public static ConditionalAuthorizationData Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, parent =>
    {
        var reader = parent.ReadSequence();
        var count = KerberosAsn.ReadInt(reader, 0);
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
