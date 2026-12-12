using System.Buffers;
using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AttributeType = Smb.Kerberos.GoCredentialAttributeType;

namespace Smb.Kerberos;

internal static class GoCredentialGob
{
    private const int MaximumBytes = 4 * 1024 * 1024;
    private const int MaximumTypes = 128;
    private const int MaximumCount = 65536;
    private const int MaximumDepth = 32;
    private const string AttributeMapName = "map[string]interface {}";
    private const string InterfaceSliceName = "[]interface {}";
    private const string TimeRegistrationName = "time.Time";
    private const string ActiveDirectoryName = "github.com/jcmturner/gokrb5/v8/credentials.ADCredentials";

    private static readonly GoCredentialAttributeType[] Scalars =
        [AttributeType.Boolean, AttributeType.SignedInteger, AttributeType.UnsignedInteger, AttributeType.FloatingPoint, AttributeType.Bytes, AttributeType.String, AttributeType.Complex, AttributeType.Interface];
    private static readonly GoCredentialAttributeType Strings = AttributeType.Slice("[]string", AttributeType.String);
    private static readonly GoCredentialAttributeType Interfaces = AttributeType.Slice(InterfaceSliceName, AttributeType.Interface);
    private static readonly GoCredentialAttributeType Attributes = AttributeType.Map(AttributeMapName, AttributeType.String, AttributeType.Interface);
    private static readonly GoCredentialAttributeType Groups = AttributeType.Map("map[string]bool", AttributeType.String, AttributeType.Boolean);
    private static readonly GoCredentialAttributeType Principal = AttributeType.Structure("PrincipalName",
        new GoCredentialAttributeField("NameType", AttributeType.SignedInteger), new GoCredentialAttributeField("NameString", Strings));
    private static readonly GoCredentialAttributeType Snapshot = AttributeType.Structure("marshalCredentials",
        new GoCredentialAttributeField("Username", AttributeType.String), new GoCredentialAttributeField("DisplayName", AttributeType.String), new GoCredentialAttributeField("Realm", AttributeType.String), new GoCredentialAttributeField("CName", Principal),
        new GoCredentialAttributeField("Keytab", AttributeType.Boolean), new GoCredentialAttributeField("Password", AttributeType.Boolean), new GoCredentialAttributeField("Attributes", Attributes), new GoCredentialAttributeField("ValidUntil", AttributeType.Time),
        new GoCredentialAttributeField("Authenticated", AttributeType.Boolean), new GoCredentialAttributeField("Human", AttributeType.Boolean), new GoCredentialAttributeField("AuthTime", AttributeType.Time), new GoCredentialAttributeField("GroupMembership", Groups),
        new GoCredentialAttributeField("SessionID", AttributeType.String));
    private static readonly GoCredentialAttributeType ActiveDirectory = AttributeType.Structure("ADCredentials",
        new GoCredentialAttributeField("EffectiveName", AttributeType.String), new GoCredentialAttributeField("FullName", AttributeType.String), new GoCredentialAttributeField("UserID", AttributeType.SignedInteger),
        new GoCredentialAttributeField("PrimaryGroupID", AttributeType.SignedInteger), new GoCredentialAttributeField("LogOnTime", AttributeType.Time), new GoCredentialAttributeField("LogOffTime", AttributeType.Time),
        new GoCredentialAttributeField("PasswordLastSet", AttributeType.Time), new GoCredentialAttributeField("GroupMembershipSIDs", Strings), new GoCredentialAttributeField("LogonDomainName", AttributeType.String),
        new GoCredentialAttributeField("LogonDomainID", AttributeType.String), new GoCredentialAttributeField("LogonServer", AttributeType.String));

    internal static byte[] Encode(KerberosCredentials credentials)
    {
        var typed = credentials.GoAttributes;
        var attributes = new List<KeyValuePair<object?, object?>>();
        foreach (var (name, value) in credentials.Attributes)
        {
            object? attribute = typed.GetValueOrDefault(name);
            if (attribute is null && name == KerberosCredentials.ActiveDirectoryAttribute && value.ValueKind == JsonValueKind.Object && credentials.GetActiveDirectory() is { } ad)
            {
                attribute = new GoCredentialAttribute(ActiveDirectoryName, ActiveDirectory, new Dictionary<string, object?>
                {
                    ["EffectiveName"] = ad.EffectiveName,
                    ["FullName"] = ad.FullName,
                    ["UserID"] = ad.UserID,
                    ["PrimaryGroupID"] = ad.PrimaryGroupID,
                    ["LogOnTime"] = ad.LogOnTime,
                    ["LogOffTime"] = ad.LogOffTime,
                    ["PasswordLastSet"] = ad.PasswordLastSet,
                    ["GroupMembershipSIDs"] = ad.GroupMembershipSIDs,
                    ["LogonDomainName"] = ad.LogonDomainName,
                    ["LogonDomainID"] = ad.LogonDomainID,
                    ["LogonServer"] = ad.LogonServer,
                });
            }

            attributes.Add(new KeyValuePair<object?, object?>(name, attribute ?? InferAttribute(value, 0)));
        }

        return new GobEncoder().Encode(Snapshot, new Dictionary<string, object?>
        {
            ["Username"] = credentials.Username,
            ["DisplayName"] = credentials.DisplayName,
            ["Realm"] = credentials.Realm,
            ["CName"] = new Dictionary<string, object?> { ["NameType"] = (long)credentials.Principal.Type, ["NameString"] = credentials.Principal.Components },
            ["Keytab"] = credentials.HasKeytab,
            ["Password"] = credentials.HasPassword,
            ["Attributes"] = credentials.HasAttributeMap ? attributes : null,
            ["ValidUntil"] = (object?)credentials.GoValidUntil ?? credentials.ValidUntil,
            ["Authenticated"] = credentials.Authenticated,
            ["Human"] = credentials.Human,
            ["AuthTime"] = (object?)credentials.GoAuthTime ?? credentials.AuthTime,
            ["GroupMembership"] = credentials.HasGroupMembershipMap ? credentials.AuthorizationState.Select(pair => new KeyValuePair<object?, object?>(pair.Key, pair.Value)).ToArray() : null,
            ["SessionID"] = credentials.SessionIdText,
        });
    }

    internal static KerberosCredentials Decode(ReadOnlyMemory<byte> input)
    {
        try
        {
            var reader = new GobReader(input);
            var type = reader.ReadTypeId(false);
            if (reader.ReadValue(type, 0) is not Dictionary<string, object?> data)
                throw new FormatException("Expected a gokrb5 credential snapshot.");

            reader.CheckEnd();

            var cname = Get<Dictionary<string, object?>?>(data, "CName");
            var principalType = (PrincipalNameType)(cname is null ? 0 : Get<long>(cname, "NameType"));
            var principalNames = cname is null ? [] : Get<object?[]?>(cname, "NameString")?.OfType<string>().ToArray() ?? [];
            var attributes = Get<KeyValuePair<object?, object?>[]?>(data, "Attributes");
            var groups = Get<KeyValuePair<object?, object?>[]?>(data, "GroupMembership");
            var credentials = new KerberosCredentials(new PrincipalName(principalType, principalNames),
                GetText(data, "Realm"), GetText(data, "SessionID"),
                hasAttributeMap: attributes is not null, hasGroupMembershipMap: groups is not null)
            {
                Username = GetText(data, "Username"),
                DisplayName = GetText(data, "DisplayName"),
                Authenticated = Get<bool>(data, "Authenticated"),
                Human = Get<bool>(data, "Human"),
            };
            credentials.SetGoTimes(GetExactTime(data, "AuthTime"), GetExactTime(data, "ValidUntil"));

            if (attributes is not null)
            {
                foreach (var (key, value) in attributes)
                {
                    if (key is not string name)
                        throw new FormatException("Credential attribute names must be strings.");

                    if (value is null)
                        credentials.SetJsonAttribute(name, JsonElement.Parse("null"));
                    else if (value is not InterfaceValue registered)
                        throw new FormatException("Expected a Go interface credential attribute.");
                    else if (name == KerberosCredentials.ActiveDirectoryAttribute && registered.Name == ActiveDirectoryName && registered.Value is Dictionary<string, object?> ad)
                        credentials.SetAttribute(name, DecodeAd(ad), KerberosJsonContext.Default.ActiveDirectoryCredentials);
                    else if (name == KerberosCredentials.ActiveDirectoryAttribute)
                        credentials.SetJsonAttribute(name, SnapshotAttribute(reader.ConvertAttribute(registered)).Item2);
                    else
                        credentials.SetGoAttribute(name, reader.ConvertAttribute(registered));
                }
            }

            if (groups is not null)
            {
                foreach (var (key, value) in groups)
                {
                    if (key is not string name)
                        throw new FormatException("Credential authorization attribute names must be strings.");

                    credentials.AddAuthorizationAttribute(name);
                    credentials.SetAuthorizationEnabled(name, value is true);
                }
            }

            return credentials;
        }
        catch (Exception exception) when (exception is OverflowException or ArgumentException)
        {
            throw new FormatException("Invalid credential gob value.", exception);
        }
    }

    internal static byte[] EncodeSessionValues(Dictionary<string, byte[]> values)
    {
        const int map = 64;

        var output = new GobWriter();
        WriteType(output, map, new TypeDefinition(GobType.Map, string.Empty, (int)ScalarId.Interface, (int)ScalarId.Interface, []));

        var value = new GobWriter();
        value.WriteInteger(map);
        value.WriteUnsigned(0);
        value.WriteUnsigned((ulong)values.Count);
        foreach (var (name, payload) in values)
        {
            var key = new GobWriter();
            key.WriteUnsigned(0);
            key.WriteString(name);
            value.WriteString("string");
            value.WriteInteger((int)ScalarId.String);
            value.WriteBytes(key.AsSpan());

            var data = new GobWriter();
            data.WriteUnsigned(0);
            data.WriteBytes(payload);
            value.WriteString("[]uint8");
            value.WriteInteger((int)ScalarId.Bytes);
            value.WriteBytes(data.AsSpan());
        }

        output.WriteBytes(value.AsSpan());
        return output.ToArray();
    }

    internal static Dictionary<string, byte[]> DecodeSessionValues(ReadOnlyMemory<byte> input) => new GobReader(input).ReadSessionValues();

    internal static GoCredentialTime DecodeIdentityTime(ReadOnlyMemory<byte> payload)
        => DecodeTime(payload) is { Timestamp: not null } time ? time : throw new FormatException("Credential gob timestamp is outside the managed time range.");

    internal static (GoCredentialAttribute, JsonElement) SnapshotAttribute(GoCredentialAttribute attribute)
    {
        var snapshot = CopyAttribute(attribute, 0);
        return (snapshot, JsonSerializer.SerializeToElement(Project(snapshot.Type, snapshot.Value), KerberosJsonContext.Default.JsonNode));
    }

    private static ActiveDirectoryCredentials DecodeAd(Dictionary<string, object?> data) =>
        new ActiveDirectoryCredentials
        {
            EffectiveName = GetText(data, "EffectiveName"),
            FullName = GetText(data, "FullName"),
            LogOnTime = GetTime(data, "LogOnTime"),
            LogOffTime = GetTime(data, "LogOffTime"),
            PasswordLastSet = GetTime(data, "PasswordLastSet"),
            UserID = Get<long>(data, "UserID"),
            PrimaryGroupID = Get<long>(data, "PrimaryGroupID"),
            LogonDomainName = GetText(data, "LogonDomainName"),
            LogonDomainID = GetText(data, "LogonDomainID"),
            LogonServer = GetText(data, "LogonServer"),
            GroupMembershipSIDs = Get<object?[]?>(data, "GroupMembershipSIDs")?.OfType<string>().ToArray() ?? [],
        };

    private static T Get<T>(Dictionary<string, object?> data, string key) => data.TryGetValue(key, out var value) && value is T typed ? typed : default!;

    private static string GetText(Dictionary<string, object?> data, string key) => Get<string?>(data, key) ?? string.Empty;

    private static DateTimeOffset GetTime(Dictionary<string, object?> data, string key) => GetExactTime(data, key)?.Timestamp ?? default;

    private static GoCredentialTime? GetExactTime(Dictionary<string, object?> data, string key) => data.TryGetValue(key, out var value) ? DecodeIdentityTime(Require<byte[]>(value)) : null;

    private static GoCredentialTime DecodeTime(ReadOnlyMemory<byte> payload)
    {
        var data = payload.Span;
        if (data.Length is not (15 or 16) || data[0] != (data.Length == 15 ? 1 : 2))
            throw new FormatException("Invalid credential gob time.");

        var seconds = BinaryPrimitives.ReadInt64BigEndian(data[1..]);
        var nanos = BinaryPrimitives.ReadInt32BigEndian(data[9..]);
        var offset = BinaryPrimitives.ReadInt16BigEndian(data[13..]) * 60;
        if (data.Length == 16)
            offset += data[15];
        if (offset == -60) // Go's UTC sentinel
            offset = 0;
        if (nanos is < 0 or >= 1_000_000_000)
            throw new FormatException("Invalid credential gob time value.");

        DateTimeOffset? timestamp = null;
        if (seconds >= 0 && seconds <= DateTimeOffset.MaxValue.Ticks / TimeSpan.TicksPerSecond)
        {
            var ticks = seconds * TimeSpan.TicksPerSecond + nanos / 100;
            var utc = new DateTimeOffset(ticks, TimeSpan.Zero);
            timestamp = utc;
            if (offset is >= -50400 and <= 50400 && offset % 60 == 0)
            {
                var localTicks = ticks + offset * TimeSpan.TicksPerSecond;
                if (localTicks >= 0 && localTicks <= DateTimeOffset.MaxValue.Ticks)
                    timestamp = utc.ToOffset(TimeSpan.FromSeconds(offset));
            }
        }

        return new GoCredentialTime(seconds, nanos, offset, timestamp, payload);
    }

    private static GoCredentialAttribute CopyAttribute(GoCredentialAttribute attribute, int depth)
    {
        CheckDepth(depth);
        if (string.IsNullOrEmpty(attribute.RegistrationName) || Encoding.UTF8.GetByteCount(attribute.RegistrationName) > 1024 ||
            attribute.Type is null || attribute.Type.Kind == GoCredentialAttributeKind.Interface || attribute.Value is null)
        {
            throw new FormatException("Invalid Go credential attribute registration.");
        }

        return attribute with { Value = CopyValue(attribute.Type, attribute.Value, depth + 1)! };
    }

    private static object? CopyValue(GoCredentialAttributeType type, object? value, int depth)
    {
        CheckDepth(depth);
        if (type.Kind == GoCredentialAttributeKind.Interface)
            return value is null ? null : CopyAttribute(Require<GoCredentialAttribute>(value), depth);

        switch (type.Kind)
        {
            case GoCredentialAttributeKind.Array:
            case GoCredentialAttributeKind.Slice:
                var sequence = Require<IReadOnlyList<object?>>(value);
                CheckCount(sequence.Count);
                if (type.Kind == GoCredentialAttributeKind.Array && sequence.Count != type.ArrayLength)
                    throw new FormatException("Invalid Go credential attribute array length.");

                return Array.AsReadOnly(sequence.Select(item => CopyValue(type.ElementType!, item, depth + 1)).ToArray());

            case GoCredentialAttributeKind.Map:
                var entries = Require<IReadOnlyList<KeyValuePair<object?, object?>>>(value);
                CheckCount(entries.Count);
                return Array.AsReadOnly(entries.Select(entry => new KeyValuePair<object?, object?>(CopyValue(type.KeyType!, entry.Key, depth + 1), CopyValue(type.ElementType!, entry.Value, depth + 1))).ToArray());

            case GoCredentialAttributeKind.Structure:
                var fields = Require<IReadOnlyDictionary<string, object?>>(value);
                var copy = new Dictionary<string, object?>(StringComparer.Ordinal);
                foreach (var field in type.Fields)
                {
                    if (fields.TryGetValue(field.Name, out var item))
                        copy.Add(field.Name, CopyValue(field.Type, item, depth + 1));
                }

                if (fields.Count != copy.Count)
                    throw new FormatException("Go credential attribute contains fields absent from its schema.");

                return new ReadOnlyDictionary<string, object?>(copy);

            case GoCredentialAttributeKind.Bytes:
            case GoCredentialAttributeKind.Opaque:
                return (ReadOnlyMemory<byte>)(value is byte[] bytes ? (byte[])bytes.Clone() : Require<ReadOnlyMemory<byte>>(value).ToArray());
            case GoCredentialAttributeKind.Boolean:
                return Require<bool>(value);
            case GoCredentialAttributeKind.String:
                return Require<string>(value);
            case GoCredentialAttributeKind.Time:
                return value as GoCredentialTime ?? (object)Require<DateTimeOffset>(value);
            case GoCredentialAttributeKind.Complex:
                return Require<Complex>(value);
            case GoCredentialAttributeKind.SignedInteger when value is sbyte or short or int or long:
                return Convert.ToInt64(value);
            case GoCredentialAttributeKind.UnsignedInteger when value is byte or ushort or uint or ulong:
                return Convert.ToUInt64(value);
            case GoCredentialAttributeKind.FloatingPoint when value is float or double:
                return Convert.ToDouble(value);
            default:
                throw new FormatException("Credential attribute value does not match its Go wire schema.");
        }
    }

    private static T Require<T>(object? value) => value is T typed ? typed : throw new FormatException("Credential attribute value does not match its Go wire schema.");

    private static JsonNode? Project(GoCredentialAttributeType type, object? value)
    {
        switch (type.Kind)
        {
            case GoCredentialAttributeKind.Interface:
                return value is GoCredentialAttribute registered ? Project(registered.Type, registered.Value) : null;

            case GoCredentialAttributeKind.Structure:
                var fields = Require<IReadOnlyDictionary<string, object?>>(value);
                var structure = new JsonObject();
                foreach (var field in type.Fields)
                {
                    if (fields.TryGetValue(field.Name, out var item))
                        structure.Add(field.Name, Project(field.Type, item));
                }

                return structure;

            case GoCredentialAttributeKind.Array:
            case GoCredentialAttributeKind.Slice:
                return new JsonArray(Require<IReadOnlyList<object?>>(value).Select(item => Project(type.ElementType!, item)).ToArray());

            case GoCredentialAttributeKind.Map:
                var entries = Require<IReadOnlyList<KeyValuePair<object?, object?>>>(value);
                if (type.KeyType == AttributeType.String)
                {
                    var map = new JsonObject();
                    foreach (var entry in entries)
                        map.Add(Require<string>(entry.Key), Project(type.ElementType!, entry.Value));

                    return map;
                }

                return new JsonArray(entries.Select(entry => new JsonObject
                {
                    ["Key"] = Project(type.KeyType!, entry.Key),
                    ["Value"] = Project(type.ElementType!, entry.Value),
                }).ToArray());

            case GoCredentialAttributeKind.Time when value is GoCredentialTime exact:
                if (exact.Timestamp is { } timestamp)
                    return timestamp;

                return new JsonObject
                {
                    ["Seconds"] = exact.Seconds,
                    ["Nanosecond"] = exact.Nanosecond,
                    ["OffsetSeconds"] = exact.OffsetSeconds,
                };

            case GoCredentialAttributeKind.Time:
                return Require<DateTimeOffset>(value);

            case GoCredentialAttributeKind.Boolean:
                return Require<bool>(value);

            case GoCredentialAttributeKind.String:
                return Require<string>(value);

            case GoCredentialAttributeKind.Bytes:
            case GoCredentialAttributeKind.Opaque:
                return Convert.ToBase64String(Require<ReadOnlyMemory<byte>>(value).Span);

            case GoCredentialAttributeKind.SignedInteger:
                return Require<long>(value);

            case GoCredentialAttributeKind.UnsignedInteger:
                return Require<ulong>(value);

            case GoCredentialAttributeKind.FloatingPoint:
                return ProjectFloat(Require<double>(value));

            case GoCredentialAttributeKind.Complex:
                var complex = Require<Complex>(value);
                return new JsonObject { ["Real"] = ProjectFloat(complex.Real), ["Imaginary"] = ProjectFloat(complex.Imaginary) };

            default:
                throw new FormatException("Unknown Go credential attribute kind.");
        }
    }

    private static JsonNode ProjectFloat(double value) => double.IsFinite(value) ? value : value.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static GoCredentialAttribute? InferAttribute(JsonElement value, int depth)
    {
        CheckDepth(depth);
        if (value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            return null;

        if (value.ValueKind == JsonValueKind.Object)
        {
            var entries = value.EnumerateObject().Select(property => new KeyValuePair<object?, object?>(property.Name, InferAttribute(property.Value, depth + 1))).ToArray();
            return new GoCredentialAttribute(AttributeMapName, Attributes, entries);
        }

        if (value.ValueKind == JsonValueKind.Array)
        {
            CheckCount(value.GetArrayLength());

            var elements = value.EnumerateArray().Select(element => InferAttribute(element, depth + 1)).ToArray();
            var elementType = elements.Length == 0 ? AttributeType.String : elements[0]?.Type ?? AttributeType.Interface;
            if (elementType.Kind > GoCredentialAttributeKind.String || elements.Any(element => element?.Type != elementType))
                return new GoCredentialAttribute(InterfaceSliceName, Interfaces, elements);

            var name = "[]" + (elements.Length == 0 ? "string" : elements[0]!.RegistrationName);
            return new GoCredentialAttribute(name, elementType == AttributeType.String ? Strings : AttributeType.Slice(name, elementType), elements.Select(element => element!.Value).ToArray());
        }

        return value.ValueKind switch
        {
            JsonValueKind.True or JsonValueKind.False => new GoCredentialAttribute("bool", AttributeType.Boolean, value.GetBoolean()),
            JsonValueKind.String => new GoCredentialAttribute("string", AttributeType.String, value.GetString()!),
            JsonValueKind.Number when value.TryGetInt64(out var integer) => new GoCredentialAttribute("int", AttributeType.SignedInteger, integer),
            JsonValueKind.Number when value.TryGetUInt64(out var integer) => new GoCredentialAttribute("uint", AttributeType.UnsignedInteger, integer),
            JsonValueKind.Number => new GoCredentialAttribute("float64", AttributeType.FloatingPoint, value.GetDouble()),
            _ => throw new FormatException("Unsupported Go credential attribute type."),
        };
    }

    private static void CheckDepth(int depth)
    {
        if (depth >= MaximumDepth)
            throw new FormatException("Credential gob type nesting exceeds the supported limit.");
    }

    private static void CheckCount(int count)
    {
        if ((uint)count > MaximumCount)
            throw new FormatException("Invalid credential gob collection count.");
    }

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
            case GobType.Structure when type.Fields.Length > 0:
                message.WriteUnsigned(1); // Field
                message.WriteUnsigned((uint)type.Fields.Length);
                foreach (var field in type.Fields)
                {
                    message.WriteUnsigned(1); // Name
                    message.WriteString(field.Name);
                    message.WriteUnsigned(1); // Id
                    message.WriteInteger(field.Type);
                    message.WriteUnsigned(0);
                }

                break;

            case GobType.Array:
            case GobType.Slice:
                message.WriteUnsigned(1); // Elem
                message.WriteInteger(type.First);
                if (type.Kind == GobType.Array && type.Second > 0)
                {
                    message.WriteUnsigned(1); // Len
                    message.WriteInteger(type.Second);
                }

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

    private enum GobType { Array, Slice, Structure, Map, GobValue, BinaryValue, TextValue }
    private enum ScalarId { Boolean = 1, Integer, Unsigned, Floating, Bytes, String, Complex, Interface }

    private sealed record Field
    {
        public string Name { get; init; }
        public int Type { get; init; }

        public Field(string name, int type)
        {
            Name = name;
            Type = type;
        }
    }

    private sealed record TypeDefinition
    {
        public GobType Kind { get; init; }
        public string Name { get; init; }
        public int First { get; init; }
        public int Second { get; init; }
        public Field[] Fields { get; init; }

        public TypeDefinition(GobType kind, string name, int first, int second, Field[] fields)
        {
            Kind = kind;
            Name = name;
            First = first;
            Second = second;
            Fields = fields;
        }
    }

    private sealed record InterfaceValue
    {
        public string Name { get; init; }
        public int Type { get; init; }
        public object? Value { get; init; }

        public InterfaceValue(string name, int type, object? value)
        {
            Name = name;
            Type = type;
            Value = value;
        }
    }

    private sealed class GobEncoder
    {
        private readonly GobWriter _output = new GobWriter();
        private readonly Dictionary<GoCredentialAttributeType, int> _typeIds = [];
        private readonly Dictionary<(string Name, GoCredentialAttributeType Element), int> _scalarSlices = [];

        public byte[] Encode(GoCredentialAttributeType type, object value)
        {
            var id = GetTypeId(type, 0);
            var data = new GobWriter();
            data.WriteInteger(id);
            if (type.Kind != GoCredentialAttributeKind.Structure)
                data.WriteUnsigned(0);

            WriteValue(data, type, value, 0);
            _output.WriteBytes(data.AsSpan());
            return _output.ToArray();
        }

        private int GetTypeId(GoCredentialAttributeType type, int depth)
        {
            CheckDepth(depth);

            var primitive = Array.IndexOf(Scalars, type);
            if (primitive >= 0)
                return primitive + 1;
            if (_typeIds.TryGetValue(type, out var existing))
                return existing;

            var scalarSliceKey = (type.WireName, type.ElementType!);
            var scalarSlice = type.Kind == GoCredentialAttributeKind.Slice && Array.IndexOf(Scalars, type.ElementType) >= 0;
            if (scalarSlice && _scalarSlices.TryGetValue(scalarSliceKey, out var existingSlice))
                return existingSlice;

            if (_typeIds.Count >= MaximumTypes)
                throw new FormatException("Credential gob contains too many wire types.");

            var id = 64 + _typeIds.Count;
            _typeIds.Add(type, id);
            if (scalarSlice)
                _scalarSlices.Add(scalarSliceKey, id);

            var definition = type.Kind switch
            {
                GoCredentialAttributeKind.Structure => new TypeDefinition(GobType.Structure, type.WireName, 0, 0, type.Fields.Select(field => new Field(field.Name, GetTypeId(field.Type, depth + 1))).ToArray()),
                GoCredentialAttributeKind.Slice => new TypeDefinition(GobType.Slice, type.WireName, GetTypeId(type.ElementType!, depth + 1), 0, []),
                GoCredentialAttributeKind.Array => new TypeDefinition(GobType.Array, type.WireName, GetTypeId(type.ElementType!, depth + 1), type.ArrayLength, []),
                GoCredentialAttributeKind.Map => new TypeDefinition(GobType.Map, type.WireName, GetTypeId(type.KeyType!, depth + 1), GetTypeId(type.ElementType!, depth + 1), []),
                GoCredentialAttributeKind.Time => new TypeDefinition(GobType.GobValue, "Time", 0, 0, []),
                GoCredentialAttributeKind.Opaque => new TypeDefinition((GobType)type.ExternalWireType, type.WireName, 0, 0, []),
                _ => throw new FormatException("Unsupported Go credential attribute wire type."),
            };
            WriteType(_output, id, definition);
            return id;
        }

        private void WriteValue(GobWriter writer, GoCredentialAttributeType type, object? value, int depth)
        {
            CheckDepth(depth);
            switch (type.Kind)
            {
                case GoCredentialAttributeKind.Boolean:
                    writer.WriteUnsigned(Require<bool>(value) ? 1u : 0u);
                    break;

                case GoCredentialAttributeKind.SignedInteger:
                    writer.WriteInteger(Require<long>(value));
                    break;

                case GoCredentialAttributeKind.UnsignedInteger:
                    writer.WriteUnsigned(Require<ulong>(value));
                    break;

                case GoCredentialAttributeKind.FloatingPoint:
                    writer.WriteFloat(Require<double>(value));
                    break;

                case GoCredentialAttributeKind.Complex:
                    var complex = Require<Complex>(value);
                    writer.WriteFloat(complex.Real);
                    writer.WriteFloat(complex.Imaginary);
                    break;

                case GoCredentialAttributeKind.Bytes:
                case GoCredentialAttributeKind.Opaque:
                    writer.WriteBytes(value as byte[] ?? Require<ReadOnlyMemory<byte>>(value).Span);
                    break;

                case GoCredentialAttributeKind.String:
                    writer.WriteString(Require<string>(value));
                    break;

                case GoCredentialAttributeKind.Time:
                    if (value is GoCredentialTime exact)
                        writer.WriteBytes(exact.Payload.Span);
                    else
                        writer.WriteTime(Require<DateTimeOffset>(value));

                    break;

                case GoCredentialAttributeKind.Interface:
                    if (value is null)
                    {
                        writer.WriteUnsigned(0);
                        break;
                    }

                    var registered = Require<GoCredentialAttribute>(value);
                    writer.WriteString(registered.RegistrationName);
                    writer.WriteInteger(GetTypeId(registered.Type, depth + 1));

                    var data = new GobWriter();
                    if (registered.Type.Kind != GoCredentialAttributeKind.Structure)
                        data.WriteUnsigned(0);

                    WriteValue(data, registered.Type, registered.Value, depth + 1);
                    writer.WriteBytes(data.AsSpan());
                    break;

                case GoCredentialAttributeKind.Array:
                case GoCredentialAttributeKind.Slice:
                    var sequence = Require<IReadOnlyList<object?>>(value);
                    CheckCount(sequence.Count);
                    writer.WriteUnsigned((uint)sequence.Count);
                    foreach (var item in sequence)
                        WriteValue(writer, type.ElementType!, item, depth + 1);

                    break;

                case GoCredentialAttributeKind.Map:
                    var entries = Require<IReadOnlyList<KeyValuePair<object?, object?>>>(value);
                    CheckCount(entries.Count);
                    writer.WriteUnsigned((uint)entries.Count);
                    foreach (var (key, item) in entries)
                    {
                        WriteValue(writer, type.KeyType!, key, depth + 1);
                        WriteValue(writer, type.ElementType!, item, depth + 1);
                    }

                    break;

                case GoCredentialAttributeKind.Structure:
                    var fields = Require<IReadOnlyDictionary<string, object?>>(value);
                    var last = -1;
                    for (var index = 0; index < type.Fields.Count; index++)
                    {
                        var field = type.Fields[index];
                        if (!fields.TryGetValue(field.Name, out var item) || item is null)
                            continue;

                        writer.WriteUnsigned((uint)(index - last));
                        last = index;
                        WriteValue(writer, field.Type, item, depth + 1);
                    }

                    writer.WriteUnsigned(0);
                    break;

                default:
                    throw new FormatException("Unsupported Go credential attribute wire type.");
            }
        }
    }

    private sealed class GobWriter
    {
        private readonly ArrayBufferWriter<byte> _output = new ArrayBufferWriter<byte>();

        public ReadOnlySpan<byte> AsSpan() => _output.WrittenSpan;
        public byte[] ToArray() => AsSpan().ToArray();

        public void WriteUnsigned(ulong value)
        {
            if (_output.WrittenCount >= MaximumBytes)
                throw new FormatException("Credential gob exceeds the supported size.");

            var bytes = _output.GetSpan(9);
            if (value < 128)
            {
                bytes[0] = (byte)value;
                _output.Advance(1);
                return;
            }

            Span<byte> encoded = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(encoded, value);

            var count = (64 - BitOperations.LeadingZeroCount(value) + 7) / 8;
            if (count >= MaximumBytes - _output.WrittenCount)
                throw new FormatException("Credential gob exceeds the supported size.");

            bytes[0] = (byte)(256 - count);
            encoded[^count..].CopyTo(bytes[1..]);
            _output.Advance(count + 1);
        }

        public void WriteInteger(long value) => WriteUnsigned(value < 0 ? ((ulong)~value << 1) | 1 : (ulong)value << 1);

        public void WriteBytes(ReadOnlySpan<byte> value)
        {
            WriteUnsigned((uint)value.Length);
            if (value.Length > MaximumBytes - _output.WrittenCount)
                throw new FormatException("Credential gob exceeds the supported size.");

            value.CopyTo(_output.GetSpan(value.Length));
            _output.Advance(value.Length);
        }

        public void WriteString(string value) => WriteBytes(Encoding.UTF8.GetBytes(value));

        public void WriteFloat(double value) => WriteUnsigned(BinaryPrimitives.ReverseEndianness(BitConverter.DoubleToUInt64Bits(value)));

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

    private sealed class GobReader
    {
        private readonly ReadOnlyMemory<byte> _input;
        private int _position;
        private int _messageEnd;
        private readonly Dictionary<int, TypeDefinition> _types = [];
        private readonly Dictionary<int, GoCredentialAttributeType> _schemas = [];

        public GobReader(ReadOnlyMemory<byte> input)
        {
            if (input.Length > MaximumBytes)
                throw new FormatException("Credential gob exceeds the supported size.");

            _input = input;
        }

        public void CheckEnd()
        {
            if (_position != _messageEnd || _position != _input.Length)
                throw new FormatException("Unexpected data after the credential gob value.");
        }

        public Dictionary<string, byte[]> ReadSessionValues()
        {
            var id = ReadTypeId(false);
            if (!_types.TryGetValue(id, out var type) || type is not { Kind: GobType.Map, First: (int)ScalarId.Interface, Second: (int)ScalarId.Interface } || ReadUnsigned() != 0)
                throw new FormatException("Expected a Gorilla cookie session map.");

            var values = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            var count = ReadCount();
            for (var index = 0; index < count; index++)
            {
                var key = ReadValue((int)ScalarId.Interface, 0);
                var value = ReadValue((int)ScalarId.Interface, 0);
                if (key is InterfaceValue { Value: string name } && value is InterfaceValue { Value: byte[] payload })
                    values[name] = payload;
            }

            CheckEnd();
            return values;
        }

        public int ReadTypeId(bool interfaceValue)
        {
            while (true)
            {
                if (_position == _messageEnd)
                {
                    var length = checked((int)ReadUnsigned(_input.Length));
                    if (length <= 0 || length > _input.Length - _position)
                        throw new FormatException("Invalid credential gob message length.");

                    _messageEnd = _position + length;
                }

                var id = checked((int)ReadInteger());
                if (id > 0)
                    return id;
                if (id is > -64 or int.MinValue || _types.Count >= MaximumTypes)
                    throw new FormatException("Invalid credential gob type identifier.");

                ReadTypeDefinition(-id);
                if (_position < _messageEnd)
                {
                    if (!interfaceValue)
                        throw new FormatException("Unexpected data following a gob type definition.");

                    ReadDelimitedEnd();
                }
            }
        }

        public object? ReadValue(int id, int depth)
        {
            CheckDepth(depth);
            switch ((ScalarId)id)
            {
                case ScalarId.Boolean: return ReadUnsigned() != 0;

                case ScalarId.Integer: return ReadInteger();

                case ScalarId.Unsigned: return ReadUnsigned();

                case ScalarId.Floating: return ReadFloat();

                case ScalarId.Bytes: return ReadBytes().ToArray();

                case ScalarId.String: return ReadString();

                case ScalarId.Complex: return new Complex(ReadFloat(), ReadFloat());

                case ScalarId.Interface:
                    var name = ReadString();
                    if (name.Length == 0)
                        return null;
                    if (Encoding.UTF8.GetByteCount(name) > 1024)
                        throw new FormatException("Credential gob registration name is too long.");

                    var concrete = ReadTypeId(true);
                    var end = ReadDelimitedEnd();
                    var knownTypes = _types.Count;
                    if ((!_types.TryGetValue(concrete, out var concreteType) || concreteType.Kind != GobType.Structure) && ReadUnsigned() != 0)
                        throw new FormatException("Invalid credential gob interface value prefix.");

                    var value = ReadValue(concrete, depth + 1);

                    // A nested registration can split a value across several delimited segments.
                    if (knownTypes == _types.Count && _position != end)
                        throw new FormatException("Invalid gob interface value length.");

                    return new InterfaceValue(name, concrete, value);
            }

            if (!_types.TryGetValue(id, out var type))
                throw new FormatException("Unknown credential gob value type.");

            if (type.Kind == GobType.Structure)
            {
                var result = new Dictionary<string, object?>(StringComparer.Ordinal);
                var index = -1;
                while (ReadUnsigned() is ulong delta && delta != 0)
                {
                    index = checked(index + (int)delta);
                    if ((uint)index >= (uint)type.Fields.Length)
                        throw new FormatException("Invalid credential gob structure field index.");

                    var field = type.Fields[index];
                    result.Add(field.Name, ReadValue(field.Type, depth + 1));
                }

                return result;
            }

            if (type.Kind is GobType.Array or GobType.Slice)
            {
                var count = ReadCount();
                if (type.Kind == GobType.Array && count != type.Second)
                    throw new FormatException("Invalid credential gob array length.");

                var result = new object?[count];
                for (var index = 0; index < result.Length; index++)
                    result[index] = ReadValue(type.First, depth + 1);

                return result;
            }

            if (type.Kind == GobType.Map)
            {
                var result = new KeyValuePair<object?, object?>[ReadCount()];
                for (var index = 0; index < result.Length; index++)
                    result[index] = new KeyValuePair<object?, object?>(ReadValue(type.First, depth + 1), ReadValue(type.Second, depth + 1));

                return result;
            }

            return ReadBytes().ToArray();
        }

        public GoCredentialAttribute ConvertAttribute(InterfaceValue value, int depth = 0)
        {
            CheckDepth(depth);
            if (value.Name == TimeRegistrationName && _types.TryGetValue(value.Type, out var definition) && definition is { Kind: GobType.GobValue, Name: "Time" })
                return new GoCredentialAttribute(value.Name, AttributeType.Time, DecodeTime(Require<byte[]>(value.Value)));

            var schema = ConvertType(value.Type, 0);
            return new GoCredentialAttribute(value.Name, schema, ConvertValue(schema, value.Value, depth + 1)!);
        }

        private void ReadTypeDefinition(int id)
        {
            var kind = (GobType)(ReadUnsigned() - 1);
            if (kind > GobType.TextValue || ReadUnsigned() != 1)
                throw new FormatException("Invalid credential gob type definition.");

            var name = string.Empty;
            var commonField = -1;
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

            var first = 0;
            var second = 0;
            Field[] fields = [];

            var field = -1;
            while (ReadUnsigned() is ulong delta && delta != 0)
            {
                field = checked(field + (int)delta);
                switch (kind, field)
                {
                    case (GobType.Structure, 0):
                        fields = new Field[ReadCount()];

                        var names = new HashSet<string>(StringComparer.Ordinal);
                        for (var index = 0; index < fields.Length; index++)
                        {
                            if (ReadUnsigned() != 1)
                                throw new FormatException("Missing credential gob field name.");

                            var fieldName = ReadString();
                            if (fieldName.Length == 0 || !names.Add(fieldName) || ReadUnsigned() != 1)
                                throw new FormatException("Invalid credential gob field name or type.");

                            fields[index] = new Field(fieldName, ReadWireTypeId());
                            if (ReadUnsigned() != 0)
                                throw new FormatException("Unexpected credential gob field type data.");
                        }

                        break;

                    case (GobType.Array or GobType.Slice or GobType.Map, 0):
                        first = ReadWireTypeId();
                        break;

                    case (GobType.Map, 1):
                        second = ReadWireTypeId();
                        break;

                    case (GobType.Array, 1):
                        second = checked((int)ReadInteger());
                        CheckCount(second);
                        break;

                    default:
                        throw new FormatException("Unknown credential gob type field.");
                }
            }

            if ((kind is GobType.Array or GobType.Slice or GobType.Map && first == 0) || (kind == GobType.Map && second == 0) || ReadUnsigned() != 0 || !_types.TryAdd(id, new TypeDefinition(kind, name, first, second, fields)))
                throw new FormatException("Invalid credential gob type end.");
        }

        private int ReadWireTypeId()
        {
            var id = checked((int)ReadInteger());
            if (id is <= 0 or (> (int)ScalarId.Interface and < 64))
                throw new FormatException("Invalid credential gob wire type identifier.");

            return id;
        }

        private GoCredentialAttributeType ConvertType(int id, int depth)
        {
            CheckDepth(depth);
            if (id is >= (int)ScalarId.Boolean and <= (int)ScalarId.Interface)
                return Scalars[id - 1];
            if (_schemas.TryGetValue(id, out var schema))
                return schema;
            if (!_types.TryGetValue(id, out var definition))
                throw new FormatException("Unknown credential gob wire type.");

            var kind = definition.Kind switch
            {
                GobType.Array => GoCredentialAttributeKind.Array,
                GobType.Slice => GoCredentialAttributeKind.Slice,
                GobType.Structure => GoCredentialAttributeKind.Structure,
                GobType.Map => GoCredentialAttributeKind.Map,
                _ => GoCredentialAttributeKind.Opaque,
            };
            schema = new GoCredentialAttributeType(kind, definition.Name) { ExternalWireType = (int)definition.Kind };
            _schemas.Add(id, schema);
            if (kind is GoCredentialAttributeKind.Array or GoCredentialAttributeKind.Slice)
                schema.ElementType = ConvertType(definition.First, depth + 1);
            if (kind == GoCredentialAttributeKind.Array)
                schema.ArrayLength = definition.Second;

            if (kind == GoCredentialAttributeKind.Map)
            {
                schema.KeyType = ConvertType(definition.First, depth + 1);
                schema.ElementType = ConvertType(definition.Second, depth + 1);
            }

            if (kind == GoCredentialAttributeKind.Structure)
                schema.Fields = Array.AsReadOnly(definition.Fields.Select(field => new GoCredentialAttributeField(field.Name, ConvertType(field.Type, depth + 1))).ToArray());

            return schema;
        }

        private object? ConvertValue(GoCredentialAttributeType type, object? value, int depth)
        {
            CheckDepth(depth);
            return type.Kind switch
            {
                GoCredentialAttributeKind.Interface => value is InterfaceValue registered ? ConvertAttribute(registered, depth) : null,
                GoCredentialAttributeKind.Array or GoCredentialAttributeKind.Slice => Require<object?[]>(value).Select(item => ConvertValue(type.ElementType!, item, depth + 1)).ToArray(),
                GoCredentialAttributeKind.Map => Require<KeyValuePair<object?, object?>[]>(value).Select(entry =>
                    new KeyValuePair<object?, object?>(ConvertValue(type.KeyType!, entry.Key, depth + 1), ConvertValue(type.ElementType!, entry.Value, depth + 1))).ToArray(),
                GoCredentialAttributeKind.Structure => ConvertStructure(type.Fields, Require<Dictionary<string, object?>>(value), depth),
                _ => value,
            };
        }

        private Dictionary<string, object?> ConvertStructure(IReadOnlyList<GoCredentialAttributeField> fields, Dictionary<string, object?> values, int depth)
        {
            var result = new Dictionary<string, object?>(values.Count, StringComparer.Ordinal);
            foreach (var field in fields)
            {
                if (values.TryGetValue(field.Name, out var value))
                    result.Add(field.Name, ConvertValue(field.Type, value, depth + 1));
            }

            return result;
        }

        private int ReadDelimitedEnd()
        {
            var length = checked((int)ReadUnsigned());
            if (length <= 0 || length > _messageEnd - _position)
                throw new FormatException("Invalid gob delimited value length.");

            return _position + length;
        }

        private double ReadFloat() => BitConverter.UInt64BitsToDouble(BinaryPrimitives.ReverseEndianness(ReadUnsigned()));

        private int ReadCount()
        {
            var count = checked((int)ReadUnsigned());
            CheckCount(count);
            if (count > _input.Length - _position)
                throw new FormatException("Invalid credential gob collection count.");

            return count;
        }

        private long ReadInteger()
        {
            var value = ReadUnsigned();
            var magnitude = (long)(value >> 1);
            return (value & 1) == 0 ? magnitude : ~magnitude;
        }

        private ulong ReadUnsigned() => ReadUnsigned(_messageEnd);

        private ulong ReadUnsigned(int end)
        {
            if (_position >= end)
                throw new FormatException("Truncated credential gob integer.");

            int start = _input.Span[_position++];
            if (start < 128)
                return (uint)start;

            var size = 256 - start;
            if (size > 8 || size > end - _position)
                throw new FormatException("Invalid credential gob integer length.");

            ulong value = 0;
            for (var index = 0; index < size; index++)
                value = value << 8 | _input.Span[_position++];

            return value;
        }

        private ReadOnlySpan<byte> ReadBytes()
        {
            var length = checked((int)ReadUnsigned());
            if (length < 0 || length > _messageEnd - _position)
                throw new FormatException("Truncated credential gob value.");

            var value = _input.Span.Slice(_position, length);
            _position += length;
            return value;
        }

        private string ReadString() => Encoding.UTF8.GetString(ReadBytes());

    }
}
