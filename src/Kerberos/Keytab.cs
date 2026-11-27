using System.Buffers.Binary;
using System.Text;

namespace Smb.Kerberos;

public sealed record KeytabEntry
{
    public PrincipalName Principal { get; init; }
    public string Realm { get; init; }
    public DateTimeOffset Timestamp { get; init; }
    public byte ShortKeyVersion { get; init; }
    public uint KeyVersion { get; init; }
    public EncryptionKey Key { get; init; }

    /// <summary>The stored component count. A newly added version-1 entry includes the realm.</summary>
    public short PrincipalComponentCount { get; init; }

    /// <summary>The slash-separated principal components followed by @ and the entry's realm.</summary>
    public string QualifiedPrincipalName => $"{Principal}@{Realm}";

    public KeytabEntry(
        PrincipalName Principal,
        string Realm,
        DateTimeOffset Timestamp,
        byte ShortKeyVersion,
        uint KeyVersion,
        EncryptionKey Key)
    {
        this.Principal = Principal;
        this.Realm = Realm;
        this.Timestamp = Timestamp;
        this.ShortKeyVersion = ShortKeyVersion;
        this.KeyVersion = KeyVersion;
        this.Key = Key;
        this.PrincipalComponentCount = unchecked((short)Principal.Components.Count);
    }

    public void Deconstruct(
        out PrincipalName Principal,
        out string Realm,
        out DateTimeOffset Timestamp,
        out byte ShortKeyVersion,
        out uint KeyVersion,
        out EncryptionKey Key)
    {
        Principal = this.Principal;
        Realm = this.Realm;
        Timestamp = this.Timestamp;
        ShortKeyVersion = this.ShortKeyVersion;
        KeyVersion = this.KeyVersion;
        Key = this.Key;
    }
}

public sealed class Keytab
{
    private readonly List<KeytabEntry> _entries = [];

    private bool UseLittleEndian => Version == 1 && BitConverter.IsLittleEndian;

    public byte Version { get; private set; }

    public IReadOnlyList<KeytabEntry> Entries { get; }

    /// <summary>Edits the ordered entries used for encoding and lookup. The read-only Entries view reflects edits.</summary>
    public IList<KeytabEntry> MutableEntries => _entries;

    public Keytab() : this(2) { }

    public Keytab(byte version)
    {
        if (version is not (1 or 2))
            throw new ArgumentOutOfRangeException(nameof(version));
        Version = version;
        Entries = _entries.AsReadOnly();
    }

    /// <summary>Returns the redacted keytab metadata as gokrb5-compatible JSON.</summary>
    public string ToJson() => GoJson.SerializeIndented(new
    {
        Entries = _entries.Count == 0 ? null : _entries.Select(entry => new
        {
            Principal = new
            {
                entry.Realm,
                Components = entry.Principal.Components.Count == 0 ? null : entry.Principal.Components,
                NameType = entry.Principal.Type
            },
            Timestamp = GoJson.FormatTime(entry.Timestamp),
            KVNO8 = entry.ShortKeyVersion,
            Key = new { KeyType = entry.Key.Type },
            KVNO = entry.KeyVersion
        })
    });

    public static Keytab Load(string path) => Decode(File.ReadAllBytes(path));

    public static Keytab Decode(ReadOnlyMemory<byte> encoded)
    {
        var keytab = new Keytab();
        keytab.Unmarshal(encoded);
        return keytab;
    }

    /// <summary>Reads the file version and appends each complete keytab entry in file order.</summary>
    /// <remarks>A format error leaves prior entries and any completed records in the keytab.</remarks>
    public void Unmarshal(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.Length < 2 || encoded.Span[0] != 5)
            throw new FormatException("The file does not have a Kerberos keytab header.");
        Version = encoded.Span[1];
        if (Version is not (1 or 2))
            throw new FormatException("Unsupported Kerberos keytab version.");
        var records = new KeytabReader(encoded.Span[2..], UseLittleEndian);

        do
        {
            var size = records.ReadInt32();
            if (size == 0)
                break;
            if (size < 0)
            {
                if (-(long)size > records.Remaining)
                    break;
                records.Take(-size);
                continue;
            }

            var record = new KeytabReader(records.Take(size), UseLittleEndian);
            var count = record.ReadInt16() - (Version == 1 ? 1 : 0);
            if (count < 0 || count > record.Remaining / 2)
                throw new FormatException("Invalid number of principal components in keytab record.");
            var realm = record.ReadString();
            var components = new string[count];
            for (var index = 0; index < count; index++)
                components[index] = record.ReadString();
            var type = Version == 1 ? PrincipalNameType.Unknown : (PrincipalNameType)record.ReadInt32();
            var timestamp = DateTimeOffset.FromUnixTimeSeconds(record.ReadInt32()).ToLocalTime();
            var shortVersion = record.Take(1)[0];
            var keyType = (EncryptionType)record.ReadInt16();
            var key = record.Take(record.ReadInt16()).ToArray();
            var fullVersion = record.Remaining >= 4 ? unchecked((uint)record.ReadInt32()) : 0;
            _entries.Add(new KeytabEntry(new PrincipalName(type, Array.AsReadOnly(components)), realm, timestamp, shortVersion,
                fullVersion != 0 ? fullVersion : shortVersion, new EncryptionKey(keyType, key)));
        }
        while (records.Remaining >= 4);
    }

    public (EncryptionKey Key, uint KeyVersion) GetEncryptionKey(
        PrincipalName principal, string realm, uint keyVersion, EncryptionType type)
    {
        // gokrb5 starts the timestamp comparison at 0001-01-01T00:00:00Z.
        KeytabEntry? newest = null;
        foreach (var entry in _entries)
        {
            if (entry.Realm == realm && entry.Key.Type == type && (entry.KeyVersion == keyVersion || keyVersion == 0)
                && entry.Timestamp > (newest?.Timestamp ?? DateTimeOffset.MinValue) && entry.Principal.Matches(principal))
            {
                newest = entry;
            }
        }

        if (newest is null || newest.Key.Value.Length == 0)
            throw new KerberosException(KerberosErrorCode.NoKey,
                FormattableString.Invariant($"matching key not found in keytab. Looking for {GoText.Quote(principal.ToString())} realm: {realm} kvno: {keyVersion} etype: {(int)type}"));
        return (new EncryptionKey(newest.Key.Type, newest.Key.Value.ToArray()), newest.KeyVersion);
    }

    public void AddEntry(string principal, string realm, string password, DateTimeOffset timestamp,
        byte keyVersion, EncryptionType type)
    {
        var name = PrincipalName.Parse(principal).Name;
        var key = KerberosCryptography.StringToKey(type, password, name.GetSalt(realm));
        _entries.Add(new KeytabEntry(name, realm, timestamp, keyVersion, keyVersion, key)
        {
            PrincipalComponentCount = unchecked((short)(name.Components.Count + (Version == 1 ? 1 : 0)))
        });
    }

    public byte[] Encode()
    {
        using MemoryStream stream = new MemoryStream();
        stream.WriteByte(5);
        stream.WriteByte(Version);
        foreach (var entry in _entries)
        {
            using MemoryStream record = new MemoryStream();
            WriteInt16(record, entry.PrincipalComponentCount);
            WriteString(record, entry.Realm);
            foreach (var component in entry.Principal.Components)
                WriteString(record, component);
            if (Version != 1)
                WriteInt32(record, (int)entry.Principal.Type);
            WriteInt32(record, unchecked((int)entry.Timestamp.ToUnixTimeSeconds()));
            record.WriteByte(entry.ShortKeyVersion);
            WriteInt16(record, checked((short)entry.Key.Type));
            WriteInt16(record, checked((short)entry.Key.Value.Length));
            record.Write(entry.Key.Value);
            WriteInt32(record, unchecked((int)entry.KeyVersion));
            WriteInt32(stream, checked((int)record.Length));
            record.Position = 0;
            record.CopyTo(stream);
        }
        return stream.ToArray();
    }

    public void Write(Stream stream) => WriteTo(stream);

    /// <summary>Writes the encoded keytab in one stream operation and returns its byte count.</summary>
    public int WriteTo(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var encoded = Encode();
        stream.Write(encoded, 0, encoded.Length);
        return encoded.Length;
    }

    /// <summary>Calls a writer once with the encoded keytab and returns its reported count and error.</summary>
    /// <remarks>Encoding overflow returns zero and the error before invoking the writer.</remarks>
    public (int BytesWritten, Exception? Error) WriteCounted(
        Func<ReadOnlyMemory<byte>, (int BytesWritten, Exception? Error)> writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        byte[] encoded;
        try { encoded = Encode(); }
        catch (OverflowException error) { return (0, error); }
        return writer(encoded);
    }

    private void WriteString(Stream writer, string value)
    {
        var encoded = Encoding.UTF8.GetBytes(value);
        WriteInt16(writer, checked((short)encoded.Length));
        writer.Write(encoded);
    }

    private void WriteInt16(Stream writer, short value)
    {
        Span<byte> bytes = stackalloc byte[2];
        if (UseLittleEndian)
            BinaryPrimitives.WriteInt16LittleEndian(bytes, value);
        else
            BinaryPrimitives.WriteInt16BigEndian(bytes, value);
        writer.Write(bytes);
    }

    private void WriteInt32(Stream writer, int value)
    {
        Span<byte> bytes = stackalloc byte[4];
        if (UseLittleEndian)
            BinaryPrimitives.WriteInt32LittleEndian(bytes, value);
        else
            BinaryPrimitives.WriteInt32BigEndian(bytes, value);
        writer.Write(bytes);
    }

    private ref struct KeytabReader
    {
        private ReadOnlySpan<byte> _input;
        private readonly bool _littleEndian;

        public readonly int Remaining => _input.Length;

        public KeytabReader(ReadOnlySpan<byte> input, bool littleEndian)
        {
            _input = input;
            _littleEndian = littleEndian;
        }

        public ReadOnlySpan<byte> Take(int count)
        {
            if ((uint)count > (uint)_input.Length)
                throw new FormatException("Truncated Kerberos keytab record.");
            var result = _input[..count];
            _input = _input[count..];
            return result;
        }

        public short ReadInt16() => _littleEndian
            ? BinaryPrimitives.ReadInt16LittleEndian(Take(2))
            : BinaryPrimitives.ReadInt16BigEndian(Take(2));

        public int ReadInt32() => _littleEndian
            ? BinaryPrimitives.ReadInt32LittleEndian(Take(4))
            : BinaryPrimitives.ReadInt32BigEndian(Take(4));

        public string ReadString() => Encoding.UTF8.GetString(Take(ReadInt16()));
    }
}
