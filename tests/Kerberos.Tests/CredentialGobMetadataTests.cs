using System.Numerics;
using Smb.Kerberos;
using AttributeType = Smb.Kerberos.GoCredentialAttributeType;

public static class CredentialGobMetadataTests
{
    private const string RatingName = "fixture/v1.Rating";
    private const string EventName = "fixture/v1.Event";
    private const string NotesName = "[]interface {}";
    private const string ConfirmedName = "map[int16]string";

    [Fact]
    public static void PreservesGobCredentialMetadata()
    {
        var fixture = KerberosTestFixtures.Hex("credential-metadata-gob");
        var fromGo = KerberosCredentials.DecodeGoGob(fixture);
        Check(fromGo);

        var roundtrip = fromGo.EncodeGoGob();
        Check(KerberosCredentials.DecodeGoGob(roundtrip));

        var authored = new KerberosCredentials("fixture", "SMB.TEST");
        var rating = new GoCredentialAttribute(RatingName, AttributeType.SignedInteger, (short)-7);
        var notesType = AttributeType.Slice(NotesName, AttributeType.Interface);
        var confirmedType = AttributeType.Map(ConfirmedName, AttributeType.SignedInteger, AttributeType.String);
        var venueType = AttributeType.Structure("Venue", new GoCredentialAttributeField("Name", AttributeType.String), new GoCredentialAttributeField("Capacity", AttributeType.UnsignedInteger));
        var eventType = AttributeType.Structure("Event", new GoCredentialAttributeField("Title", AttributeType.String), new GoCredentialAttributeField("Venue", venueType),
            new GoCredentialAttributeField("Slots", AttributeType.Array("[2]int16", AttributeType.SignedInteger, 2)),
            new GoCredentialAttributeField("Confirmed", confirmedType), new GoCredentialAttributeField("Notes", notesType));

        var slots = new object?[] { 0L, 3L };
        byte[] flags = [1, 2];

        var importedEvent = (IReadOnlyDictionary<string, object?>)fromGo.GoAttributes["event"].Value;
        var importedNotes = (IReadOnlyList<object?>)importedEvent["Notes"]!;
        authored.SetGoAttribute("event", new GoCredentialAttribute(EventName, eventType, new Dictionary<string, object?>
        {
            ["Title"] = "Workshop",
            ["Venue"] = new Dictionary<string, object?> { ["Name"] = "Room B", ["Capacity"] = 24u },
            ["Slots"] = slots,
            ["Confirmed"] = new KeyValuePair<object?, object?>[] { new KeyValuePair<object?, object?>(4, "A"), new KeyValuePair<object?, object?>(-1, "B") },
            ["Notes"] = new object?[]
            {
                rating,
                new GoCredentialAttribute("uint8", AttributeType.UnsignedInteger, (byte)255),
                new GoCredentialAttribute("float32", AttributeType.FloatingPoint, 1.25f),
                new GoCredentialAttribute("[]int16", AttributeType.Slice("[]int16", AttributeType.SignedInteger), new object?[] { -2, 3 }),
                new GoCredentialAttribute("[]uint8", AttributeType.Bytes, flags),
                null,
                new GoCredentialAttribute("map[string]interface {}",
                    AttributeType.Map("map[string]interface {}", AttributeType.String, AttributeType.Interface),
                    new KeyValuePair<object?, object?>[] { new KeyValuePair<object?, object?>("week", new GoCredentialAttribute("int8", AttributeType.SignedInteger, (sbyte)3)) }),
                importedNotes[7],
            },
        }));
        slots[1] = 82L;
        flags[0] = 0;
        authored.SetGoAttribute("badge", fromGo.GoAttributes["badge"]);
        authored.SetGoAttribute("rating", rating);
        authored.SetGoAttribute("signed", new GoCredentialAttribute("int8", AttributeType.SignedInteger, (sbyte)-128));
        authored.SetGoAttribute("unsigned", new GoCredentialAttribute("uint16", AttributeType.UnsignedInteger, ushort.MaxValue));
        authored.SetGoAttribute("floating", new GoCredentialAttribute("float32", AttributeType.FloatingPoint, 1.25f));
        authored.SetGoAttribute("position", new GoCredentialAttribute("complex64", AttributeType.Complex, new Complex(6, -2)));
        authored.SetGoAttribute("unavailable", new GoCredentialAttribute("float64", AttributeType.FloatingPoint, double.PositiveInfinity));
        authored.SetGoAttribute("seats", new GoCredentialAttribute(ConfirmedName, confirmedType, new KeyValuePair<object?, object?>[] { new KeyValuePair<object?, object?>(2, "East") }));
        authored.SetAttribute("items", new object?[] { null, "name", 42UL, new[] { true, false } });
        Verify("[]interface {}", KerberosCredentials.DecodeGoGob(authored.EncodeGoGob()).GoAttributes["items"].RegistrationName);

        authored.SetGoAttribute("items", new GoCredentialAttribute(NotesName, notesType, new object?[]
        {
            null, new GoCredentialAttribute("string", AttributeType.String, "name"),
            new GoCredentialAttribute("uint64", AttributeType.UnsignedInteger, 42UL),
            new GoCredentialAttribute("[]bool", AttributeType.Slice("[]bool", AttributeType.Boolean), new object?[] { true, false }),
        }));

        var managed = authored.EncodeGoGob();
        Check(KerberosCredentials.DecodeGoGob(managed));

        var json = KerberosCredentials.Decode(authored.Encode());
        Verify(true, System.Text.Json.JsonElement.DeepEquals(authored.Attributes["event"], json.Attributes["event"]));
        Verify(0, json.GoAttributes.Count);

        authored.SetAttribute("rating", 17);
        Verify(false, authored.GoAttributes.ContainsKey("rating"));
        Verify("int", KerberosCredentials.DecodeGoGob(authored.EncodeGoGob()).GoAttributes["rating"].RegistrationName);
        Verify(true, authored.RemoveAttribute("event"));
        Verify(false, authored.GoAttributes.ContainsKey("event"));
        authored.SetAttributes(authored.Attributes);
        Verify(0, authored.GoAttributes.Count);

        Reject(fixture[..^1]);
        Reject([..fixture, 0]);
        if (Environment.GetEnvironmentVariable("KERBEROS_TEST_WRITE_METADATA_GOB") is { } path)
        {
            File.WriteAllText(path, Convert.ToHexString(managed));
            File.WriteAllText(path + ".roundtrip", Convert.ToHexString(roundtrip));
        }
    }

    private static void Check(KerberosCredentials credentials)
    {
        Verify("fixture", credentials.Username);
        Verify(EventName, credentials.GoAttributes["event"].RegistrationName);
        Verify(RatingName, credentials.GoAttributes["rating"].RegistrationName);
        Verify(-7L, credentials.GoAttributes["rating"].Value);
        Verify("int8", credentials.GoAttributes["signed"].RegistrationName);
        Verify(-128L, credentials.GoAttributes["signed"].Value);
        Verify("uint16", credentials.GoAttributes["unsigned"].RegistrationName);
        Verify(65535UL, credentials.GoAttributes["unsigned"].Value);
        Verify("float32", credentials.GoAttributes["floating"].RegistrationName);
        Verify(1.25, credentials.GoAttributes["floating"].Value);
        Verify("complex64", credentials.GoAttributes["position"].RegistrationName);
        Verify(new Complex(6, -2), credentials.GoAttributes["position"].Value);
        Verify(double.PositiveInfinity, credentials.GoAttributes["unavailable"].Value);
        Verify(ConfirmedName, credentials.GoAttributes["seats"].RegistrationName);

        var badge = credentials.GoAttributes["badge"];
        Verify("fixture/v1.Badge", badge.RegistrationName);
        Verify(GoCredentialAttributeKind.Opaque, badge.Type.Kind);
        Verify("v1:featured", System.Text.Encoding.UTF8.GetString(((ReadOnlyMemory<byte>)badge.Value).Span));

        var eventFields = (IReadOnlyDictionary<string, object?>)credentials.GoAttributes["event"].Value;
        var notes = (IReadOnlyList<object?>)eventFields["Notes"]!;
        var eventTime = (GoCredentialTime)((GoCredentialAttribute)notes[7]!).Value;
        Verify(123456789, eventTime.Nanosecond);
        Verify(new DateTimeOffset(2026, 6, 17, 10, 0, 0, TimeSpan.Zero).AddTicks(1_234_567), eventTime.Timestamp!.Value);

        var item = credentials.GoAttributes["items"];
        Verify(NotesName, item.RegistrationName);
        Verify("uint64", ((GoCredentialAttribute)((IReadOnlyList<object?>)item.Value)[2]!).RegistrationName);

        var eventProjection = credentials.Attributes["event"];
        Verify("Workshop", eventProjection.GetProperty("Title").GetString()!);
        Verify("Room B", eventProjection.GetProperty("Venue").GetProperty("Name").GetString()!);
        Verify(3, eventProjection.GetProperty("Slots")[1].GetInt32());
        Verify("AQI=", eventProjection.GetProperty("Notes")[4].GetString()!);
        Verify(System.Text.Json.JsonValueKind.Null, eventProjection.GetProperty("Notes")[5].ValueKind);
        Verify(3, eventProjection.GetProperty("Notes")[6].GetProperty("week").GetInt32());
        Verify(eventTime.Timestamp.Value, eventProjection.GetProperty("Notes")[7].GetDateTimeOffset());
        Verify(65535UL, credentials.Attributes["unsigned"].GetUInt64());
        Verify(6d, credentials.Attributes["position"].GetProperty("Real").GetDouble());
        Verify(-2d, credentials.Attributes["position"].GetProperty("Imaginary").GetDouble());
        Verify("Infinity", credentials.Attributes["unavailable"].GetString()!);
        Verify(2L, credentials.Attributes["seats"][0].GetProperty("Key").GetInt64());
        Verify("East", credentials.Attributes["seats"][0].GetProperty("Value").GetString()!);
    }

    private static void Reject(byte[] invalid)
    {
        try
        {
            KerberosCredentials.DecodeGoGob(invalid);
        }
        catch (FormatException)
        {
            return;
        }

        throw new InvalidOperationException("Expected invalid credential gob to be rejected.");
    }

    private static void Verify(object expected, object actual)
    {
        if (!Equals(expected, actual))
            throw new InvalidOperationException($"Expected {expected}, got {actual}.");
    }
}
