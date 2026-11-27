namespace Smb.Kerberos;

/// <summary>The wire type of an application value in a Go credential snapshot.</summary>
public enum GoCredentialAttributeKind
{
    Boolean, SignedInteger, UnsignedInteger, FloatingPoint, Bytes, String, Complex, Interface,
    Array, Slice, Structure, Map, Time, Opaque
}

public sealed record GoCredentialAttributeField
{
    public string Name { get; init; }
    public GoCredentialAttributeType Type { get; init; }

    public GoCredentialAttributeField(string Name, GoCredentialAttributeType Type)
    {
        this.Name = Name;
        this.Type = Type;
    }

    public void Deconstruct(out string Name, out GoCredentialAttributeType Type)
    {
        Name = this.Name;
        Type = this.Type;
    }
}

/// <summary>A Go gob wire schema. Registered interface names are carried by <see cref="GoCredentialAttribute"/>.</summary>
public sealed class GoCredentialAttributeType
{
    public static GoCredentialAttributeType Boolean { get; } = new GoCredentialAttributeType(GoCredentialAttributeKind.Boolean);
    public static GoCredentialAttributeType SignedInteger { get; } = new GoCredentialAttributeType(GoCredentialAttributeKind.SignedInteger);
    public static GoCredentialAttributeType UnsignedInteger { get; } = new GoCredentialAttributeType(GoCredentialAttributeKind.UnsignedInteger);
    public static GoCredentialAttributeType FloatingPoint { get; } = new GoCredentialAttributeType(GoCredentialAttributeKind.FloatingPoint);
    public static GoCredentialAttributeType Bytes { get; } = new GoCredentialAttributeType(GoCredentialAttributeKind.Bytes);
    public static GoCredentialAttributeType String { get; } = new GoCredentialAttributeType(GoCredentialAttributeKind.String);
    public static GoCredentialAttributeType Complex { get; } = new GoCredentialAttributeType(GoCredentialAttributeKind.Complex);
    public static GoCredentialAttributeType Interface { get; } = new GoCredentialAttributeType(GoCredentialAttributeKind.Interface);
    public static GoCredentialAttributeType Time { get; } = new GoCredentialAttributeType(GoCredentialAttributeKind.Time, "Time");

    internal int ExternalWireType { get; init; }

    public GoCredentialAttributeKind Kind { get; }
    public string WireName { get; }
    public GoCredentialAttributeType? KeyType { get; internal set; }
    public GoCredentialAttributeType? ElementType { get; internal set; }
    public int ArrayLength { get; internal set; }
    public IReadOnlyList<GoCredentialAttributeField> Fields { get; internal set; } = [];

    internal GoCredentialAttributeType(GoCredentialAttributeKind kind, string wireName = "")
    {
        Kind = kind;
        WireName = wireName ?? throw new ArgumentNullException(nameof(wireName));
    }

    public static GoCredentialAttributeType Array(string wireName, GoCredentialAttributeType elementType, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        return new GoCredentialAttributeType(GoCredentialAttributeKind.Array, wireName) { ElementType = elementType ?? throw new ArgumentNullException(nameof(elementType)), ArrayLength = length };
    }

    public static GoCredentialAttributeType Slice(string wireName, GoCredentialAttributeType elementType) => new GoCredentialAttributeType(GoCredentialAttributeKind.Slice, wireName) { ElementType = elementType ?? throw new ArgumentNullException(nameof(elementType)) };

    public static GoCredentialAttributeType Map(string wireName, GoCredentialAttributeType keyType, GoCredentialAttributeType elementType) =>
        new GoCredentialAttributeType(GoCredentialAttributeKind.Map, wireName)
        {
            KeyType = keyType ?? throw new ArgumentNullException(nameof(keyType)),
            ElementType = elementType ?? throw new ArgumentNullException(nameof(elementType))
        };

    public static GoCredentialAttributeType Structure(string wireName, params GoCredentialAttributeField[] fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        var snapshot = (GoCredentialAttributeField[])fields.Clone();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var field in snapshot)
        {
            if (field is null || string.IsNullOrEmpty(field.Name) || field.Type is null || !names.Add(field.Name))
                throw new ArgumentException("Gob field names must be unique and each field needs a schema.", nameof(fields));
        }
        return new GoCredentialAttributeType(GoCredentialAttributeKind.Structure, wireName) { Fields = System.Array.AsReadOnly(snapshot) };
    }
}

/// <summary>Data stored in a Go interface with the exact name supplied to gob registration.</summary>
/// <remarks>
/// Use bool, long, ulong, double, byte[] or ReadOnlyMemory&lt;byte&gt;, string,
/// System.Numerics.Complex, and DateTimeOffset for scalar values. Decoded time.Time values
/// use <see cref="GoCredentialTime"/> and opaque custom-marshaled values use ReadOnlyMemory&lt;byte&gt;.
/// Arrays and slices
/// take IReadOnlyList&lt;object?&gt;, structs take IReadOnlyDictionary&lt;string, object?&gt;,
/// and maps take IReadOnlyList&lt;KeyValuePair&lt;object?, object?&gt;&gt;. Interface fields
/// and elements contain another GoCredentialAttribute or null.
/// </remarks>
public sealed record GoCredentialAttribute
{
    public string RegistrationName { get; init; }
    public GoCredentialAttributeType Type { get; init; }
    public object Value { get; init; }

    public GoCredentialAttribute(string RegistrationName, GoCredentialAttributeType Type, object Value)
    {
        this.RegistrationName = RegistrationName;
        this.Type = Type;
        this.Value = Value;
    }

    public void Deconstruct(out string RegistrationName, out GoCredentialAttributeType Type, out object Value)
    {
        RegistrationName = this.RegistrationName;
        Type = this.Type;
        Value = this.Value;
    }
}

/// <summary>A registered Go time.Time value with its original gob precision and offset.</summary>
public sealed class GoCredentialTime
{
    /// <summary>Whole seconds since 0001-01-01 at 00:00 UTC.</summary>
    public long Seconds { get; }
    public int Nanosecond { get; }
    public int OffsetSeconds { get; }

    /// <summary>The managed projection, when the instant fits in DateTimeOffset.</summary>
    /// <remarks>Uses 100 ns precision and UTC for offsets beyond the range or precision of DateTimeOffset.</remarks>
    public DateTimeOffset? Timestamp { get; }

    internal ReadOnlyMemory<byte> Payload { get; }

    internal GoCredentialTime(long seconds, int nanosecond, int offsetSeconds, DateTimeOffset? timestamp, ReadOnlyMemory<byte> payload)
    {
        Seconds = seconds;
        Nanosecond = nanosecond;
        OffsetSeconds = offsetSeconds;
        Timestamp = timestamp;
        Payload = payload;
    }
}
