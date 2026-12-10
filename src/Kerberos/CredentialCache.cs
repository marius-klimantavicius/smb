using System.Buffers.Binary;
using System.Text;

namespace Smb.Kerberos;

public sealed record RealmPrincipal
{
    public PrincipalName Principal { get; init; }
    public string Realm { get; init; }

    public RealmPrincipal(PrincipalName principal, string realm)
    {
        Principal = principal;
        Realm = realm;
    }
}
public sealed record CredentialCacheHeader
{
    public ushort Type { get; init; }
    public byte[] Value { get; init; }

    public CredentialCacheHeader(ushort type, byte[] value)
    {
        Type = type;
        Value = value;
    }
}
public sealed record CredentialCacheEntry
{
    public RealmPrincipal Client { get; init; }
    public RealmPrincipal Service { get; init; }
    public EncryptionKey SessionKey { get; init; }
    public DateTimeOffset AuthTime { get; init; }
    public DateTimeOffset StartTime { get; init; }
    public DateTimeOffset EndTime { get; init; }
    public DateTimeOffset RenewUntil { get; init; }
    public bool IsSessionKey { get; init; }
    public KerberosFlags Flags { get; init; }
    public IReadOnlyList<HostAddress> Addresses { get; init; }
    public IReadOnlyList<AuthorizationData> AuthorizationData { get; init; }
    public byte[] Ticket { get; init; }
    public byte[] SecondTicket { get; init; }

    public CredentialCacheEntry(
        RealmPrincipal client,
        RealmPrincipal service,
        EncryptionKey sessionKey,
        DateTimeOffset authTime,
        DateTimeOffset startTime,
        DateTimeOffset endTime,
        DateTimeOffset renewUntil,
        bool isSessionKey,
        KerberosFlags flags,
        IReadOnlyList<HostAddress> addresses,
        IReadOnlyList<AuthorizationData> authorizationData,
        byte[] ticket,
        byte[] secondTicket)
    {
        Client = client;
        Service = service;
        SessionKey = sessionKey;
        AuthTime = authTime;
        StartTime = startTime;
        EndTime = endTime;
        RenewUntil = renewUntil;
        IsSessionKey = isSessionKey;
        Flags = flags;
        Addresses = addresses;
        AuthorizationData = authorizationData;
        Ticket = ticket;
        SecondTicket = secondTicket;
    }
}

public sealed partial class CredentialCache
{
    private readonly List<CredentialCacheEntry> _entries = [];

    public byte Version { get; private set; }
    public RealmPrincipal DefaultPrincipal { get; private set; } = new RealmPrincipal(new PrincipalName(PrincipalNameType.Unknown, []), string.Empty);
    public IReadOnlyList<CredentialCacheHeader> Header { get; private set; } = [];
    public IReadOnlyList<CredentialCacheEntry> Entries { get; }

    /// <summary>Gets or sets the caller-supplied path metadata. Newly loaded caches have an empty path.</summary>
    public string Path { get; set; } = string.Empty;

    public CredentialCache() => Entries = _entries.AsReadOnly();

    public static CredentialCache Load(string path)
    {
        var encoded = File.ReadAllBytes(path);
        try
        {
            var cache = new CredentialCache();
            cache.Unmarshal(encoded, allowUnknownHeaders: true);
            return cache;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(encoded);
        }
    }

    public static CredentialCache Decode(ReadOnlyMemory<byte> encoded)
    {
        var cache = new CredentialCache();
        cache.Unmarshal(encoded);
        return cache;
    }

    /// <summary>Reads cache metadata and appends each complete credential in file order.</summary>
    /// <remarks>Version 4 replaces the header. Older versions retain it. The path is caller metadata.</remarks>
    public void Unmarshal(ReadOnlyMemory<byte> encoded) => Unmarshal(encoded, allowUnknownHeaders: false);

    /// <summary>Returns a new identity for the cache's default principal.</summary>
    public KerberosCredentials GetClientCredentials() => new KerberosCredentials(DefaultPrincipal.Principal, DefaultPrincipal.Realm, string.Empty, hasAttributeMap: false, hasGroupMembershipMap: false);

    public bool Contains(PrincipalName service) => GetEntry(service) is not null;

    public CredentialCacheEntry? GetEntry(PrincipalName service) => Entries.FirstOrDefault(entry => entry.Service.Principal.Matches(service));

    public IEnumerable<CredentialCacheEntry> GetEntries() => Entries.Where(entry => !entry.Service.Realm.StartsWith("X-CACHECONF", StringComparison.Ordinal)).ToArray();

    private void Unmarshal(ReadOnlyMemory<byte> encoded, bool allowUnknownHeaders)
    {
        if (encoded.Length < 2 || encoded.Span[0] != 5)
            throw new FormatException("Invalid Kerberos credential cache version.");

        Version = encoded.Span[1];
        if (Version is < 1 or > 4)
            throw new FormatException("Invalid Kerberos credential cache version.");

        var littleEndian = Version <= 2 && BitConverter.IsLittleEndian;
        var reader = new CacheReader(encoded.Span[2..], littleEndian);
        if (Version == 4)
        {
            List<CredentialCacheHeader> headers = [];

            var header = new CacheReader(reader.Take(reader.ReadUInt16()), littleEndian);
            while (header.Remaining > 0)
            {
                var type = header.ReadUInt16();
                var value = header.Take(header.ReadUInt16()).ToArray();
                if (type == 1 ? value.Length != 8 : !allowUnknownHeaders)
                    throw new FormatException("Invalid Kerberos credential cache header.");

                headers.Add(new CredentialCacheHeader(type, value));
            }

            Header = headers.AsReadOnly();
        }

        DefaultPrincipal = reader.ReadPrincipal(Version);
        while (reader.Remaining > 0)
            _entries.Add(reader.ReadCredential(Version));
    }

    private ref struct CacheReader
    {
        private ReadOnlySpan<byte> _input;
        private readonly bool _littleEndian;

        public readonly int Remaining => _input.Length;

        public CacheReader(ReadOnlySpan<byte> input, bool littleEndian)
        {
            _input = input;
            _littleEndian = littleEndian;
        }

        public ReadOnlySpan<byte> Take(int count)
        {
            if ((uint)count > (uint)_input.Length)
                throw new FormatException("Truncated Kerberos credential cache.");

            var current = _input[..count];
            _input = _input[count..];
            return current;
        }

        public ushort ReadUInt16() => _littleEndian ? BinaryPrimitives.ReadUInt16LittleEndian(Take(2)) : BinaryPrimitives.ReadUInt16BigEndian(Take(2));

        internal RealmPrincipal ReadPrincipal(int version)
        {
            var type = version == 1 ? PrincipalNameType.Unknown : (PrincipalNameType)ReadInt32();
            var length = ReadCount(4, version == 1 ? 1 : 0);
            var realm = Encoding.UTF8.GetString(Take(ReadInt32()));
            var names = new string[length];
            for (var index = 0; index < names.Length; index++)
                names[index] = Encoding.UTF8.GetString(Take(ReadInt32()));

            return new RealmPrincipal(new PrincipalName(type, Array.AsReadOnly(names)), realm);
        }

        internal CredentialCacheEntry ReadCredential(int version)
        {
            var client = ReadPrincipal(version);
            var server = ReadPrincipal(version);
            var type = (EncryptionType)ReadUInt16();
            if (version == 3)
                type = (EncryptionType)ReadUInt16();

            var key = new EncryptionKey(type, ReadData());
            var auth = ReadTime();
            var start = ReadTime();
            var end = ReadTime();
            var renew = ReadTime();
            var session = Take(1)[0] != 0;
            var flags = new KerberosFlags(BinaryPrimitives.ReadUInt32BigEndian(Take(4)));
            var addresses = new HostAddress[ReadCount(6)];
            for (var index = 0; index < addresses.Length; index++)
                addresses[index] = new HostAddress((short)ReadUInt16(), ReadData());

            var data = new AuthorizationData[ReadCount(6)];
            for (var index = 0; index < data.Length; index++)
                data[index] = new AuthorizationData((short)ReadUInt16(), ReadData());

            return new CredentialCacheEntry(client, server, key, auth, start, end, renew, session, flags, Array.AsReadOnly(addresses), Array.AsReadOnly(data), ReadData(), ReadData());
        }

        private int ReadInt32() => _littleEndian ? BinaryPrimitives.ReadInt32LittleEndian(Take(4)) : BinaryPrimitives.ReadInt32BigEndian(Take(4));

        // gokrb5 decodes FILE timestamps with time.Unix, which uses the local time zone.
        private DateTimeOffset ReadTime() => DateTimeOffset.FromUnixTimeSeconds(ReadInt32()).ToLocalTime();

        private int ReadCount(int entryMinimumSize, int adjustment = 0)
        {
            var count = ReadInt32();
            if (count < adjustment || count - adjustment > Remaining / entryMinimumSize)
                throw new FormatException("Invalid count in a Kerberos credential cache.");

            return count - adjustment;
        }

        private byte[] ReadData() => Take(ReadInt32()).ToArray();
    }
}
