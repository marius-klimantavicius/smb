using System.Buffers.Binary;
using System.Text;

namespace Smb.Kerberos;

public sealed record RealmPrincipal
{
    public PrincipalName Principal { get; init; }
    public string Realm { get; init; }

    public RealmPrincipal(PrincipalName Principal, string Realm)
    {
        this.Principal = Principal;
        this.Realm = Realm;
    }

    public void Deconstruct(out PrincipalName Principal, out string Realm)
    {
        Principal = this.Principal;
        Realm = this.Realm;
    }
}
public sealed record CredentialCacheHeader
{
    public ushort Type { get; init; }
    public byte[] Value { get; init; }

    public CredentialCacheHeader(ushort Type, byte[] Value)
    {
        this.Type = Type;
        this.Value = Value;
    }

    public void Deconstruct(out ushort Type, out byte[] Value)
    {
        Type = this.Type;
        Value = this.Value;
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
        RealmPrincipal Client,
        RealmPrincipal Service,
        EncryptionKey SessionKey,
        DateTimeOffset AuthTime,
        DateTimeOffset StartTime,
        DateTimeOffset EndTime,
        DateTimeOffset RenewUntil,
        bool IsSessionKey,
        KerberosFlags Flags,
        IReadOnlyList<HostAddress> Addresses,
        IReadOnlyList<AuthorizationData> AuthorizationData,
        byte[] Ticket,
        byte[] SecondTicket)
    {
        this.Client = Client;
        this.Service = Service;
        this.SessionKey = SessionKey;
        this.AuthTime = AuthTime;
        this.StartTime = StartTime;
        this.EndTime = EndTime;
        this.RenewUntil = RenewUntil;
        this.IsSessionKey = IsSessionKey;
        this.Flags = Flags;
        this.Addresses = Addresses;
        this.AuthorizationData = AuthorizationData;
        this.Ticket = Ticket;
        this.SecondTicket = SecondTicket;
    }

    public void Deconstruct(
        out RealmPrincipal Client,
        out RealmPrincipal Service,
        out EncryptionKey SessionKey,
        out DateTimeOffset AuthTime,
        out DateTimeOffset StartTime,
        out DateTimeOffset EndTime,
        out DateTimeOffset RenewUntil,
        out bool IsSessionKey,
        out KerberosFlags Flags,
        out IReadOnlyList<HostAddress> Addresses,
        out IReadOnlyList<AuthorizationData> AuthorizationData,
        out byte[] Ticket,
        out byte[] SecondTicket)
    {
        Client = this.Client;
        Service = this.Service;
        SessionKey = this.SessionKey;
        AuthTime = this.AuthTime;
        StartTime = this.StartTime;
        EndTime = this.EndTime;
        RenewUntil = this.RenewUntil;
        IsSessionKey = this.IsSessionKey;
        Flags = this.Flags;
        Addresses = this.Addresses;
        AuthorizationData = this.AuthorizationData;
        Ticket = this.Ticket;
        SecondTicket = this.SecondTicket;
    }
}

public sealed class CredentialCache
{
    private readonly List<CredentialCacheEntry> _entries = [];

    public byte Version { get; private set; }
    public RealmPrincipal DefaultPrincipal { get; private set; } = new RealmPrincipal(new PrincipalName(PrincipalNameType.Unknown, []), string.Empty);
    public IReadOnlyList<CredentialCacheHeader> Header { get; private set; } = [];
    public IReadOnlyList<CredentialCacheEntry> Entries { get; }

    /// <summary>Gets or sets the caller-supplied path metadata. Newly loaded caches have an empty path.</summary>
    public string Path { get; set; } = string.Empty;

    public CredentialCache() => Entries = _entries.AsReadOnly();

    public static CredentialCache Load(string path) => Decode(File.ReadAllBytes(path));

    public static CredentialCache Decode(ReadOnlyMemory<byte> encoded)
    {
        var cache = new CredentialCache();
        cache.Unmarshal(encoded);
        return cache;
    }

    /// <summary>Reads cache metadata and appends each complete credential in file order.</summary>
    /// <remarks>Version 4 replaces the header. Older versions retain it. The path is caller metadata.</remarks>
    public void Unmarshal(ReadOnlyMemory<byte> encoded)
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
                if (type != 1 || value.Length != 8)
                    throw new FormatException("Invalid Kerberos credential cache header.");
                headers.Add(new CredentialCacheHeader(type, value));
            }
            Header = headers.AsReadOnly();
        }

        DefaultPrincipal = reader.ReadPrincipal(Version);
        while (reader.Remaining > 0)
            _entries.Add(reader.ReadCredential(Version));
    }

    /// <summary>Returns a new identity for the cache's default principal.</summary>
    public KerberosCredentials GetClientCredentials() => new KerberosCredentials(DefaultPrincipal.Principal, DefaultPrincipal.Realm, string.Empty, hasAttributeMap: false, hasGroupMembershipMap: false);

    public bool Contains(PrincipalName service) => GetEntry(service) is not null;

    public CredentialCacheEntry? GetEntry(PrincipalName service)
        => Entries.FirstOrDefault(entry => entry.Service.Principal.Matches(service));

    public IEnumerable<CredentialCacheEntry> GetEntries()
        => Entries.Where(entry => !entry.Service.Realm.StartsWith("X-CACHECONF", StringComparison.Ordinal)).ToArray();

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

        public ushort ReadUInt16() => _littleEndian
            ? BinaryPrimitives.ReadUInt16LittleEndian(Take(2)) : BinaryPrimitives.ReadUInt16BigEndian(Take(2));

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
            EncryptionKey key = new EncryptionKey(type, ReadData());
            var auth = ReadTime();
            var start = ReadTime();
            var end = ReadTime();
            var renew = ReadTime();
            var session = Take(1)[0] != 0;
            KerberosFlags flags = new KerberosFlags(BinaryPrimitives.ReadUInt32BigEndian(Take(4)));
            var addresses = new HostAddress[ReadCount(6)];
            for (var index = 0; index < addresses.Length; index++)
                addresses[index] = new HostAddress((short)ReadUInt16(), ReadData());
            var data = new AuthorizationData[ReadCount(6)];
            for (var index = 0; index < data.Length; index++)
                data[index] = new AuthorizationData((short)ReadUInt16(), ReadData());
            return new CredentialCacheEntry(client, server, key, auth, start, end, renew, session, flags, Array.AsReadOnly(addresses),
                Array.AsReadOnly(data), ReadData(), ReadData());
        }

        private int ReadInt32() => _littleEndian
            ? BinaryPrimitives.ReadInt32LittleEndian(Take(4)) : BinaryPrimitives.ReadInt32BigEndian(Take(4));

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
