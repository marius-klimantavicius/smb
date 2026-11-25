using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Smb.Kerberos;

public sealed record KeytabEntry(
    PrincipalName Principal, string Realm, DateTimeOffset Timestamp,
    byte ShortKeyVersion, uint KeyVersion, EncryptionKey Key);

public sealed class Keytab
{
    private readonly List<KeytabEntry> entries = [];
    private int decodedEntryCount;

    public Keytab() : this(2) { }

    public Keytab(byte version)
    {
        if (version is not (1 or 2))
            throw new ArgumentOutOfRangeException(nameof(version));
        Version = version;
    }

    public byte Version { get; }

    public IReadOnlyList<KeytabEntry> Entries => entries.AsReadOnly();

    /// <summary>Returns the redacted keytab metadata as gokrb5-compatible JSON.</summary>
    public string ToJson() => GoJson.SerializeIndented(new
    {
        Entries = entries.Count == 0 ? null : entries.Select((entry, index) => new
        {
            Principal = new
            {
                entry.Realm,
                Components = entry.Principal.Components.Count == 0 ? null : entry.Principal.Components,
                NameType = entry.Principal.Type
            },
            // Go decodes Unix seconds in the local zone and keeps the caller's offset for added entries.
            Timestamp = GoJson.FormatTime(index < decodedEntryCount ? entry.Timestamp.ToLocalTime() : entry.Timestamp),
            KVNO8 = entry.ShortKeyVersion,
            Key = new { KeyType = entry.Key.Type },
            KVNO = entry.KeyVersion
        })
    });

    public static Keytab Load(string path) => Decode(File.ReadAllBytes(path));

    public static Keytab Decode(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.Length < 2 || encoded.Span[0] != 5)
            throw new FormatException("The file does not have a Kerberos keytab header.");
        byte version = encoded.Span[1];
        if (version is not (1 or 2))
            throw new FormatException("Unsupported Kerberos keytab version.");
        Keytab result = new(version);
        var records = new KeytabReader(encoded.Span[2..], result.UseLittleEndian);

        do
        {
            int size = records.ReadInt32();
            if (size == 0)
                break;
            if (size < 0)
            {
                if (-(long)size > records.Remaining)
                    break;
                records.Take(-size);
                continue;
            }

            var record = new KeytabReader(records.Take(size), result.UseLittleEndian);
            int count = record.ReadInt16() - (version == 1 ? 1 : 0);
            if (count < 0 || count > record.Remaining / 2)
                throw new FormatException("Invalid number of principal components in keytab record.");
            string realm = record.ReadString();
            var components = new string[count];
            for (int index = 0; index < count; index++)
                components[index] = record.ReadString();
            PrincipalNameType type = version == 1 ? PrincipalNameType.Unknown : (PrincipalNameType)record.ReadInt32();
            var timestamp = DateTimeOffset.FromUnixTimeSeconds(record.ReadInt32());
            byte shortVersion = record.Take(1)[0];
            var keyType = (EncryptionType)record.ReadInt16();
            byte[] key = record.Take(record.ReadInt16()).ToArray();
            uint fullVersion = record.Remaining >= 4 ? unchecked((uint)record.ReadInt32()) : 0;
            result.entries.Add(new(new(type, Array.AsReadOnly(components)), realm, timestamp, shortVersion,
                fullVersion != 0 ? fullVersion : shortVersion, new(keyType, key)));
        }
        while (records.Remaining >= 4);

        result.decodedEntryCount = result.entries.Count;
        return result;
    }

    public (EncryptionKey Key, uint KeyVersion) GetEncryptionKey(
        PrincipalName principal, string realm, uint keyVersion, EncryptionType type)
    {
        // gokrb5 starts the timestamp comparison at 0001-01-01T00:00:00Z.
        KeytabEntry? newest = null;
        foreach (KeytabEntry entry in entries)
        {
            if (entry.Realm == realm && entry.Key.Type == type && (entry.KeyVersion == keyVersion || keyVersion == 0)
                && entry.Timestamp > (newest?.Timestamp ?? DateTimeOffset.MinValue) && entry.Principal.Matches(principal))
            {
                newest = entry;
            }
        }

        if (newest is null || newest.Key.Value.Length == 0)
            throw new KerberosException(KerberosErrorCode.NoKey,
                FormattableString.Invariant($"matching key not found in keytab. Looking for {QuotePrincipal(principal)} realm: {realm} kvno: {keyVersion} etype: {(int)type}"));
        return (new(newest.Key.Type, newest.Key.Value.ToArray()), newest.KeyVersion);
    }

    public void AddEntry(string principal, string realm, string password, DateTimeOffset timestamp,
        byte keyVersion, EncryptionType type)
    {
        PrincipalName name = PrincipalName.Parse(principal).Name;
        var key = KerberosCryptography.StringToKey(type, password, name.GetSalt(realm));
        entries.Add(new(name, realm, timestamp, keyVersion, keyVersion, key));
    }

    public byte[] Encode()
    {
        using MemoryStream stream = new();
        Write(stream);
        return stream.ToArray();
    }

    public void Write(Stream stream)
    {
        stream.WriteByte(5);
        stream.WriteByte(Version);
        for (int index = 0; index < entries.Count; index++)
        {
            KeytabEntry entry = entries[index];
            using MemoryStream record = new();
            // gokrb5 v8.4.4 preserves the normalized component count from v1 records it has read.
            int count = entry.Principal.Components.Count + (Version == 1 && index >= decodedEntryCount ? 1 : 0);
            WriteInt16(record, checked((short)count));
            WriteString(record, entry.Realm);
            foreach (string component in entry.Principal.Components)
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
    }

    private static string QuotePrincipal(PrincipalName principal)
    {
        // Go's %q leaves printable Unicode in place and escapes other runes.
        var quoted = new StringBuilder("\"");
        foreach (Rune rune in principal.ToString().EnumerateRunes())
        {
            quoted.Append(rune.Value switch
            {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\a' => "\\a",
                '\b' => "\\b",
                '\f' => "\\f",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                '\v' => "\\v",
                < ' ' or 0x7f => FormattableString.Invariant($"\\x{rune.Value:x2}"),
                ' ' => " ",
                _ when Rune.GetUnicodeCategory(rune) is UnicodeCategory.SpaceSeparator or UnicodeCategory.LineSeparator
                    or UnicodeCategory.ParagraphSeparator or UnicodeCategory.Control or UnicodeCategory.Format
                    or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned
                    => rune.IsBmp ? FormattableString.Invariant($"\\u{rune.Value:x4}")
                        : FormattableString.Invariant($"\\U{rune.Value:x8}"),
                _ => rune.ToString()
            });
        }
        return quoted.Append('"').ToString();
    }

    private bool UseLittleEndian => Version == 1 && BitConverter.IsLittleEndian;

    private void WriteString(Stream writer, string value)
    {
        byte[] encoded = Encoding.UTF8.GetBytes(value);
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
        private ReadOnlySpan<byte> input;
        private readonly bool littleEndian;

        public KeytabReader(ReadOnlySpan<byte> input, bool littleEndian)
        {
            this.input = input;
            this.littleEndian = littleEndian;
        }

        public readonly int Remaining => input.Length;

        public ReadOnlySpan<byte> Take(int count)
        {
            if ((uint)count > (uint)input.Length)
                throw new FormatException("Truncated Kerberos keytab record.");
            ReadOnlySpan<byte> result = input[..count];
            input = input[count..];
            return result;
        }

        public short ReadInt16() => littleEndian
            ? BinaryPrimitives.ReadInt16LittleEndian(Take(2))
            : BinaryPrimitives.ReadInt16BigEndian(Take(2));

        public int ReadInt32() => littleEndian
            ? BinaryPrimitives.ReadInt32LittleEndian(Take(4))
            : BinaryPrimitives.ReadInt32BigEndian(Take(4));

        public string ReadString() => Encoding.UTF8.GetString(Take(ReadInt16()));
    }
}
