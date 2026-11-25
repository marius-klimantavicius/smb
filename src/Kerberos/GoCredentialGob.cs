using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace Smb.Kerberos;

// The gob wire types are limited to the types used by gokrb5 identity snapshots.
internal static class GoCredentialGob
{
    private const int SnapshotId = 64;
    private const int PrincipalId = 65;
    private const int StringsId = 66;
    private const int AttributesId = 67;
    private const int TimeId = 68;
    private const int GroupsId = 69;
    private const int ActiveDirectoryId = 70;
    private const string ActiveDirectoryType = "github.com/jcmturner/gokrb5/v8/credentials.ADCredentials";
    private const int Boolean = 1;
    private const int Integer = 2;
    private const int Unsigned = 3;
    private const int Floating = 4;
    private const int Bytes = 5;
    private const int String = 6;
    private const int Interface = 8;
    private const string SessionCredentials = "github.com/jcmturner/gokrb5/v8/sessionCredentials";

    private enum GobType { Array, Slice, Structure, Map, GobValue, BinaryValue, TextValue }

    private sealed record Field(string Name, int Type);
    private sealed record TypeDefinition(GobType Kind, string Name, int First, int Second, Field[] Fields);
    private static readonly Dictionary<int, TypeDefinition> Types = new()
    {
        [SnapshotId] = new(GobType.Structure, "marshalCredentials", 0, 0,
        [
            new("Username", String), new("DisplayName", String), new("Realm", String), new("CName", PrincipalId),
            new("Keytab", Boolean), new("Password", Boolean), new("Attributes", AttributesId),
            new("ValidUntil", TimeId), new("Authenticated", Boolean), new("Human", Boolean), new("AuthTime", TimeId),
            new("GroupMembership", GroupsId), new("SessionID", String)
        ]),
        [PrincipalId] = new(GobType.Structure, "PrincipalName", 0, 0, [new("NameType", Integer), new("NameString", StringsId)]),
        [StringsId] = new(GobType.Slice, "[]string", String, 0, []),
        [AttributesId] = new(GobType.Map, "map[string]interface {}", String, Interface, []),
        [TimeId] = new(GobType.GobValue, "Time", 0, 0, []),
        [GroupsId] = new(GobType.Map, "map[string]bool", String, Boolean, []),
        [ActiveDirectoryId] = new(GobType.Structure, "ADCredentials", 0, 0,
        [
            new("EffectiveName", String), new("FullName", String), new("UserID", Integer), new("PrimaryGroupID", Integer),
            new("LogOnTime", TimeId), new("LogOffTime", TimeId), new("PasswordLastSet", TimeId),
            new("GroupMembershipSIDs", StringsId), new("LogonDomainName", String), new("LogonDomainID", String),
            new("LogonServer", String)
        ])
    };

    internal static byte[] Encode(KerberosCredentials credentials)
    {
        var output = new GobWriter();
        var sliceTypes = new Dictionary<int, int>();
        foreach (JsonElement attribute in credentials.Attributes.Values)
            CollectTypes(attribute, sliceTypes);

        foreach ((int id, TypeDefinition type) in Types)
            WriteType(output, id, type);
        foreach ((int itemType, int slice) in sliceTypes)
            WriteType(output, slice, new(GobType.Slice, "[]" + ScalarName(itemType), itemType, 0, []));

        var value = new GobWriter();
        value.WriteInteger(SnapshotId);
        WriteStructure(value, SnapshotId, [
            credentials.Username, credentials.DisplayName, credentials.Realm,
            new object?[] { (long)credentials.Principal.Type, credentials.Principal.Components },
            credentials.HasKeytab, credentials.HasPassword, credentials.Attributes, credentials.ValidUntil,
            credentials.Authenticated, credentials.Human, credentials.AuthTime,
            credentials.AuthorizationState, credentials.SessionId.ToString("D")
        ], sliceTypes);
        output.WriteBytes(value.AsSpan());
        return output.ToArray();
    }

    private static void CollectTypes(JsonElement value, Dictionary<int, int> slices)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty property in value.EnumerateObject())
                CollectTypes(property.Value, slices);
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            int id = FindArrayType(value);
            if (id != 0 && id != String && !slices.ContainsKey(id))
                slices.Add(id, 71 + slices.Count);
        }
    }

    internal static KerberosCredentials Decode(ReadOnlyMemory<byte> input)
    {
        if (input.Length > 4 * 1024 * 1024)
            throw new FormatException("Credential gob exceeds the supported size.");
        var reader = new GobReader(input);
        int type = reader.ReadTypeId(false);
        if (reader.ReadValue(type, 0) is not Dictionary<string, object?> data)
            throw new FormatException("Expected a gokrb5 credential snapshot.");

        Dictionary<string, object?>? cname = Get<Dictionary<string, object?>?>(data, "CName");
        var principalType = (PrincipalNameType)(cname is null ? 0 : Get<long>(cname, "NameType"));
        string[] principalNames = cname is null ? [] : Get<object?[]?>(cname, "NameString")?.OfType<string>().ToArray() ?? [];
        var credentials = new KerberosCredentials(new PrincipalName(principalType, principalNames), GetText(data, "Realm"))
        {
            Username = GetText(data, "Username"), DisplayName = GetText(data, "DisplayName"),
            Authenticated = Get<bool>(data, "Authenticated"), Human = Get<bool>(data, "Human"),
            ValidUntil = Get<DateTimeOffset>(data, "ValidUntil"), AuthTime = Get<DateTimeOffset>(data, "AuthTime"),
            SessionId = Guid.TryParse(GetText(data, "SessionID"), out Guid id) ? id : Guid.Empty
        };

        if (Get<Dictionary<string, object?>?>(data, "Attributes") is {} attributes)
        {
            foreach ((string key, object? value) in attributes)
            {
                if (key == KerberosCredentials.ActiveDirectoryAttribute && value is Dictionary<string, object?> ad)
                    credentials.SetAttribute(key, DecodeAd(ad));
                else
                    credentials.SetAttribute(key, value);
            }
        }
        if (Get<Dictionary<string, object?>?>(data, "GroupMembership") is {} groups)
        {
            foreach ((string key, object? value) in groups)
            {
                credentials.AddAuthorizationAttribute(key);
                credentials.SetAuthorizationEnabled(key, value is true);
            }
        }
        return credentials;
    }

    internal static byte[] EncodeSessionCredentials(ReadOnlySpan<byte> credentials)
    {
        const int map = 64;
        var output = new GobWriter();
        WriteType(output, map, new(GobType.Map, string.Empty, Interface, Interface, []));
        var value = new GobWriter();
        value.WriteInteger(map);
        value.WriteUnsigned(0);
        value.WriteUnsigned(1);
        var key = new GobWriter();
        key.WriteUnsigned(0);
        key.WriteString(SessionCredentials);
        value.WriteString("string");
        value.WriteInteger(String);
        value.WriteBytes(key.AsSpan());
        var data = new GobWriter();
        data.WriteUnsigned(0);
        data.WriteBytes(credentials);
        value.WriteString("[]uint8");
        value.WriteInteger(Bytes);
        value.WriteBytes(data.AsSpan());
        output.WriteBytes(value.AsSpan());
        return output.ToArray();
    }

    internal static byte[]? DecodeSessionCredentials(ReadOnlyMemory<byte> input)
        => new GobReader(input).ReadSessionCredentials();

    private static ActiveDirectoryCredentials DecodeAd(Dictionary<string, object?> data) => new()
    {
        EffectiveName = GetText(data, "EffectiveName"), FullName = GetText(data, "FullName"),
        LogOnTime = Get<DateTimeOffset>(data, "LogOnTime"), LogOffTime = Get<DateTimeOffset>(data, "LogOffTime"),
        PasswordLastSet = Get<DateTimeOffset>(data, "PasswordLastSet"),
        UserID = Get<long>(data, "UserID"), PrimaryGroupID = Get<long>(data, "PrimaryGroupID"),
        LogonDomainName = GetText(data, "LogonDomainName"), LogonDomainID = GetText(data, "LogonDomainID"),
        LogonServer = GetText(data, "LogonServer"),
        GroupMembershipSIDs = Get<object?[]?>(data, "GroupMembershipSIDs")?.OfType<string>().ToArray() ?? []
    };

    private static T Get<T>(Dictionary<string, object?> data, string key)
        => data.TryGetValue(key, out object? value) && value is T typed ? typed : default!;

    private static string GetText(Dictionary<string, object?> data, string key) => Get<string?>(data, key) ?? string.Empty;

    private static void WriteType(GobWriter output, int id, TypeDefinition type)
    {
        var message = new GobWriter();
        message.WriteInteger(-id);
        message.WriteUnsigned((uint)type.Kind + 1);
        message.WriteUnsigned(1); // CommonType
        if (type.Name.Length != 0)
        {
            message.WriteUnsigned(1); // Name
            message.WriteString(type.Name);
        }
        message.WriteUnsigned(type.Name.Length == 0 ? 2u : 1u); // Id
        message.WriteInteger(id);
        message.WriteUnsigned(0);
        switch (type.Kind)
        {
            case GobType.Structure:
                message.WriteUnsigned(1); // Field
                message.WriteUnsigned((uint)type.Fields.Length);
                foreach (Field field in type.Fields)
                {
                    message.WriteUnsigned(1); // Name
                    message.WriteString(field.Name);
                    message.WriteUnsigned(1); // Id
                    message.WriteInteger(field.Type);
                    message.WriteUnsigned(0);
                }
                break;
            case GobType.Slice:
                message.WriteUnsigned(1); // Elem
                message.WriteInteger(type.First);
                break;
            case GobType.Map:
                message.WriteUnsigned(1); // Key
                message.WriteInteger(type.First);
                message.WriteUnsigned(1); // Elem
                message.WriteInteger(type.Second);
                break;
        }

        message.WriteUnsigned(0); // Type
        message.WriteUnsigned(0); // WireType
        output.WriteBytes(message.AsSpan());
    }

    private static void WriteStructure(GobWriter writer, int type, object?[] fields, Dictionary<int, int> sliceTypes)
    {
        int last = -1;
        for (int index = 0; index < fields.Length; index++)
        {
            object? value = fields[index];
            if (value is null or "" or false || value is long signed && signed == 0 ||
                value is DateTimeOffset time && time == default || value is IReadOnlyList<string> list && list.Count == 0)
                continue;

            writer.WriteUnsigned((uint)(index - last));
            last = index;
            switch (value)
            {
                case string text: writer.WriteString(text); break;
                case bool flag: writer.WriteUnsigned(flag ? 1u : 0u); break;
                case long number: writer.WriteInteger(number); break;
                case DateTimeOffset timeValue: writer.WriteTime(timeValue); break;
                case IReadOnlyList<string> names: writer.WriteStrings(names); break;
                case object?[] structure: WriteStructure(writer, Types[type].Fields[index].Type, structure, sliceTypes); break;
                case IReadOnlyDictionary<string, bool> groups:
                    writer.WriteUnsigned((uint)groups.Count);
                    foreach ((string name, bool enabled) in groups)
                    {
                        writer.WriteString(name);
                        writer.WriteUnsigned(enabled ? 1u : 0u);
                    }
                    break;
                case IReadOnlyDictionary<string, JsonElement> attributes:
                    WriteAttributes(writer, attributes, sliceTypes);
                    break;
                default: throw new InvalidOperationException("Unsupported credential gob field.");
            }
        }
        writer.WriteUnsigned(0);
    }

    private static void WriteAttributes(GobWriter writer, IReadOnlyDictionary<string, JsonElement> attributes,
        Dictionary<int, int> sliceTypes)
    {
        writer.WriteUnsigned((uint)attributes.Count);
        foreach ((string name, JsonElement value) in attributes)
        {
            writer.WriteString(name);
            WriteAttribute(writer, name, value, sliceTypes);
        }
    }

    private static void WriteAttribute(GobWriter writer, string name, JsonElement value, Dictionary<int, int> sliceTypes)
    {
        if (value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            writer.WriteUnsigned(0);
            return;
        }

        int type;
        string typeName;
        var data = new GobWriter();
        if (value.ValueKind == JsonValueKind.Object && name == KerberosCredentials.ActiveDirectoryAttribute &&
            value.Deserialize<ActiveDirectoryCredentials>() is { } ad)
        {
            type = ActiveDirectoryId;
            typeName = ActiveDirectoryType;
            WriteStructure(data, type, [
                ad.EffectiveName, ad.FullName, ad.UserID, ad.PrimaryGroupID,
                ad.LogOnTime, ad.LogOffTime, ad.PasswordLastSet, ad.GroupMembershipSIDs,
                ad.LogonDomainName, ad.LogonDomainID, ad.LogonServer
            ], sliceTypes);
        }
        else if (value.ValueKind == JsonValueKind.Object)
        {
            type = AttributesId;
            typeName = "map[string]interface {}";
            data.WriteUnsigned(0);
            var values = value.EnumerateObject().ToArray();
            data.WriteUnsigned((uint)values.Length);
            foreach (JsonProperty property in values)
            {
                data.WriteString(property.Name);
                WriteAttribute(data, property.Name, property.Value, sliceTypes);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            int item = FindArrayType(value);
            if (item == 0)
                throw new FormatException($"The credential attribute {name} needs a homogeneous array.");
            type = item == String ? StringsId : sliceTypes[item];
            typeName = "[]" + ScalarName(item);
            data.WriteUnsigned(0);
            data.WriteUnsigned((uint)value.GetArrayLength());
            foreach (JsonElement element in value.EnumerateArray())
                WriteScalar(data, item, element);
        }
        else
        {
            type = GetScalarType(value);
            typeName = ScalarName(type);
            data.WriteUnsigned(0);
            WriteScalar(data, type, value);
        }

        writer.WriteString(typeName);
        writer.WriteInteger(type);
        writer.WriteBytes(data.AsSpan());
    }

    private static int GetScalarType(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.True or JsonValueKind.False => Boolean,
        JsonValueKind.String => String,
        JsonValueKind.Number when value.TryGetInt64(out _) => Integer,
        JsonValueKind.Number when value.TryGetUInt64(out _) => Unsigned,
        JsonValueKind.Number => Floating,
        _ => 0
    };

    private static int FindArrayType(JsonElement array)
    {
        int type = 0;
        foreach (JsonElement value in array.EnumerateArray())
        {
            int item = GetScalarType(value);
            if (item == 0 || type != 0 && type != item)
                return 0;
            type = item;
        }
        return type == 0 ? String : type;
    }

    private static string ScalarName(int type) => type switch
    {
        Boolean => "bool",
        Integer => "int",
        Unsigned => "uint",
        Floating => "float64",
        String => "string",
        _ => throw new FormatException("Unsupported gokrb5 credential attribute type.")
    };

    private static void WriteScalar(GobWriter writer, int type, JsonElement value)
    {
        switch (type)
        {
            case Boolean: writer.WriteUnsigned(value.GetBoolean() ? 1u : 0u); break;
            case Integer: writer.WriteInteger(value.GetInt64()); break;
            case Unsigned: writer.WriteUnsigned(value.GetUInt64()); break;
            case Floating: writer.WriteUnsigned(BinaryPrimitives.ReverseEndianness(BitConverter.DoubleToUInt64Bits(value.GetDouble()))); break;
            case String: writer.WriteString(value.GetString()!); break;
            default: throw new FormatException("Unsupported gokrb5 credential attribute value.");
        }
    }

    private sealed class GobWriter
    {
        private readonly System.Buffers.ArrayBufferWriter<byte> output = new();

        public ReadOnlySpan<byte> AsSpan() => output.WrittenSpan;
        public byte[] ToArray() => AsSpan().ToArray();

        public void WriteUnsigned(ulong value)
        {
            Span<byte> bytes = output.GetSpan(9);
            if (value < 128)
            {
                bytes[0] = (byte)value;
                output.Advance(1);
                return;
            }
            Span<byte> encoded = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(encoded, value);
            int count = (64 - System.Numerics.BitOperations.LeadingZeroCount(value) + 7) / 8;
            bytes[0] = (byte)(256 - count);
            encoded[^count..].CopyTo(bytes[1..]);
            output.Advance(count + 1);
        }

        public void WriteInteger(long value) => WriteUnsigned(value < 0 ? ((ulong)~value << 1) | 1 : (ulong)value << 1);

        public void WriteBytes(ReadOnlySpan<byte> value)
        {
            WriteUnsigned((uint)value.Length);
            value.CopyTo(output.GetSpan(value.Length));
            output.Advance(value.Length);
        }

        public void WriteString(string value) => WriteBytes(Encoding.UTF8.GetBytes(value));

        public void WriteStrings(IReadOnlyList<string> values)
        {
            WriteUnsigned((uint)values.Count);
            foreach (string value in values)
                WriteString(value);
        }

        public void WriteTime(DateTimeOffset time)
        {
            Span<byte> data = stackalloc byte[15];
            data[0] = 1;
            BinaryPrimitives.WriteInt64BigEndian(data[1..], time.UtcTicks / TimeSpan.TicksPerSecond);
            BinaryPrimitives.WriteInt32BigEndian(data[9..], (int)(time.UtcTicks % TimeSpan.TicksPerSecond) * 100);
            BinaryPrimitives.WriteInt16BigEndian(data[13..], time.Offset == TimeSpan.Zero ? (short)-1 : (short)time.Offset.TotalMinutes);
            WriteBytes(data);
        }
    }

    private sealed class GobReader(ReadOnlyMemory<byte> input)
    {
        private int position;
        private int messageEnd;
        private readonly Dictionary<int, TypeDefinition> types = [];

        public byte[]? ReadSessionCredentials()
        {
            int id = ReadTypeId(false);
            if (!types.TryGetValue(id, out TypeDefinition? type) ||
                type is not { Kind: GobType.Map, First: Interface, Second: Interface } || ReadUnsigned() != 0)
                throw new FormatException("Expected a Gorilla cookie session map.");

            byte[]? credentials = null;
            int count = ReadCount();
            for (int index = 0; index < count; index++)
            {
                object? key = ReadValue(Interface, 0);
                object? value = ReadValue(Interface, 0);
                if (key is string name && name == SessionCredentials)
                    credentials = value as byte[];
            }
            if (position != messageEnd || position != input.Length)
                throw new FormatException("Unexpected data after Gorilla cookie session map.");
            return credentials;
        }

        public int ReadTypeId(bool interfaceValue)
        {
            while (true)
            {
                if (position == messageEnd)
                {
                    int length = checked((int)ReadUnsigned(input.Length));
                    if (length <= 0 || length > input.Length - position)
                        throw new FormatException("Invalid credential gob message length.");
                    messageEnd = position + length;
                }
                int id = checked((int)ReadInteger());
                if (id > 0)
                    return id;
                if (id > -64 || types.Count >= 128)
                    throw new FormatException("Invalid credential gob type identifier.");
                ReadTypeDefinition(-id);
                if (position < messageEnd)
                {
                    if (!interfaceValue)
                        throw new FormatException("Unexpected data following a gob type definition.");
                    ReadUnsigned();
                }
            }
        }

        private void ReadTypeDefinition(int id)
        {
            var kind = (GobType)(ReadUnsigned() - 1);
            if (kind > GobType.TextValue || ReadUnsigned() != 1)
                throw new FormatException("Invalid credential gob type definition.");
            string name = string.Empty;
            int commonField = -1;
            while (ReadUnsigned() is ulong delta && delta != 0)
            {
                commonField += checked((int)delta);
                switch (commonField)
                {
                    case 0: name = ReadString(); break;
                    case 1:
                        if (ReadInteger() != id)
                            throw new FormatException("Inconsistent credential gob type identifier.");
                        break;
                    default: throw new FormatException("Unknown credential gob common type field.");
                }
            }

            int first = 0;
            int second = 0;
            Field[] fields = [];
            if (kind is GobType.Structure or GobType.Slice or GobType.Map or GobType.Array)
            {
                if (ReadUnsigned() != 1)
                    throw new FormatException("Missing credential gob type fields.");
                if (kind == GobType.Structure)
                {
                    int count = ReadCount();
                    fields = new Field[count];
                    for (int index = 0; index < fields.Length; index++)
                    {
                        if (ReadUnsigned() != 1)
                            throw new FormatException("Missing credential gob field name.");
                        string fieldName = ReadString();
                        if (ReadUnsigned() != 1)
                            throw new FormatException("Missing credential gob field type.");
                        fields[index] = new(fieldName, checked((int)ReadInteger()));
                        if (ReadUnsigned() != 0)
                            throw new FormatException("Unexpected credential gob field type data.");
                    }
                }
                else
                {
                    first = checked((int)ReadInteger());
                    if (kind == GobType.Map || kind == GobType.Array)
                    {
                        if (ReadUnsigned() != 1)
                            throw new FormatException("Missing credential gob collection type.");
                        second = checked((int)ReadInteger());
                    }
                }
            }

            if (ReadUnsigned() != 0 || ReadUnsigned() != 0 || types.ContainsKey(id))
                throw new FormatException("Invalid credential gob type end.");
            types.Add(id, new(kind, name, first, second, fields));
        }

        public object? ReadValue(int id, int depth)
        {
            if (depth >= 32)
                throw new FormatException("Credential gob type nesting exceeds the supported limit.");
            switch (id)
            {
                case Boolean: return ReadUnsigned() != 0;
                case Integer: return ReadInteger();
                case Unsigned: return ReadUnsigned();
                case Floating: return BitConverter.UInt64BitsToDouble(BinaryPrimitives.ReverseEndianness(ReadUnsigned()));
                case Bytes: return ReadBytes().ToArray();
                case String: return ReadString();
                case Interface:
                    string name = ReadString();
                    if (name.Length == 0)
                        return null;
                    int concrete = ReadTypeId(true);
                    ReadUnsigned(); // The delimited interface may contain further type definitions.
                    if ((!types.TryGetValue(concrete, out TypeDefinition? concreteType) || concreteType.Kind != GobType.Structure) &&
                        ReadUnsigned() != 0)
                        throw new FormatException("Invalid credential gob interface value prefix.");
                    return ReadValue(concrete, depth + 1);
            }

            if (!types.TryGetValue(id, out TypeDefinition? type))
                throw new FormatException("Unknown credential gob value type.");
            if (type.Kind == GobType.Structure)
            {
                var result = new Dictionary<string, object?>(StringComparer.Ordinal);
                int index = -1;
                while (ReadUnsigned() is ulong delta && delta != 0)
                {
                    index = checked(index + (int)delta);
                    if ((uint)index >= (uint)type.Fields.Length)
                        throw new FormatException("Invalid credential gob structure field index.");
                    Field field = type.Fields[index];
                    result[field.Name] = ReadValue(field.Type, depth + 1);
                }
                return result;
            }

            if (type.Kind is GobType.Array or GobType.Slice)
            {
                var result = new object?[ReadCount()];
                for (int index = 0; index < result.Length; index++)
                    result[index] = ReadValue(type.First, depth + 1);
                return result;
            }

            if (type.Kind == GobType.Map)
            {
                int count = ReadCount();
                if (type.First != String)
                    throw new FormatException("Credential gob maps require string keys.");
                var result = new Dictionary<string, object?>(StringComparer.Ordinal);
                for (int index = 0; index < count; index++)
                    result[ReadString()] = ReadValue(type.Second, depth + 1);
                return result;
            }

            ReadOnlySpan<byte> data = ReadBytes();
            return type.Name == "Time" ? ReadTime(data) : data.ToArray();
        }

        private int ReadCount()
        {
            int count = checked((int)ReadUnsigned());
            if (count < 0 || count > 65536 || count > input.Length - position)
                throw new FormatException("Invalid credential gob collection count.");
            return count;
        }

        private long ReadInteger()
        {
            ulong value = ReadUnsigned();
            long magnitude = (long)(value >> 1);
            return (value & 1) == 0 ? magnitude : ~magnitude;
        }

        private ulong ReadUnsigned() => ReadUnsigned(messageEnd);

        private ulong ReadUnsigned(int end)
        {
            if (position >= end)
                throw new FormatException("Truncated credential gob integer.");
            int start = input.Span[position++];
            if (start < 128)
                return (uint)start;
            int size = 256 - start;
            if (size > 8 || size > end - position)
                throw new FormatException("Invalid credential gob integer length.");
            ulong value = 0;
            for (int index = 0; index < size; index++)
                value = value << 8 | input.Span[position++];
            return value;
        }

        private ReadOnlySpan<byte> ReadBytes()
        {
            int length = checked((int)ReadUnsigned());
            if (length < 0 || length > messageEnd - position)
                throw new FormatException("Truncated credential gob value.");
            ReadOnlySpan<byte> value = input.Span.Slice(position, length);
            position += length;
            return value;
        }

        private string ReadString() => Encoding.UTF8.GetString(ReadBytes());

        private static DateTimeOffset ReadTime(ReadOnlySpan<byte> data)
        {
            if (data.Length is not (15 or 16) || data[0] != (data.Length == 15 ? 1 : 2))
                throw new FormatException("Invalid credential gob time.");
            long seconds = BinaryPrimitives.ReadInt64BigEndian(data[1..]);
            int nanos = BinaryPrimitives.ReadInt32BigEndian(data[9..]);
            short offset = BinaryPrimitives.ReadInt16BigEndian(data[13..]);
            if (nanos is < 0 or >= 1_000_000_000 || offset is < -840 or > 840)
                throw new FormatException("Invalid credential gob time value.");
            long ticks = checked(seconds * TimeSpan.TicksPerSecond + nanos / 100);
            var utc = new DateTimeOffset(ticks, TimeSpan.Zero);
            return offset is -1 or 0 ? utc : utc.ToOffset(TimeSpan.FromMinutes(offset));
        }
    }
}
