using System.Formats.Asn1;
using System.Globalization;
using System.Text.Json;
using Smb.Kerberos;

internal static class KerberosFlagTests
{
    internal static void Run()
    {
        string fixture = Path.Combine(AppContext.BaseDirectory, "Reference", "kerberos-flags.txt");
        foreach (string line in File.ReadLines(fixture))
        {
            string[] fields = line.Split(' ');
            string model = fields[0];
            int bitLength = int.Parse(fields[1], CultureInfo.InvariantCulture);
            byte[] flags = Convert.FromHexString(fields[2]);
            byte[] original = Convert.FromHexString(fields[3]);
            byte[] modified = Convert.FromHexString(fields[4]);
            string name = $"{model} with {bitLength} bits";

            switch (model)
            {
                case "as-request":
                case "tgs-request":
                    KdcRequest request = KdcRequest.Decode(original);
                    VerifyFlags(request.Body.Options, flags, bitLength, name);
                    EqualBytes(original, request.Encode(), name);
                    KerberosFlags updated = request.Body.Options.UnsetFlags(1).SetFlags(2);
                    var changed = request with { Body = request.Body with { Options = updated } };
                    EqualBytes(modified, changed.Encode(), name);
                    Equal(updated, KdcRequestBody.Decode(changed.Body.Encode()).Options, name);
                    break;
                case "ap-request":
                    ApplicationRequest app = ApplicationRequest.Decode(original);
                    VerifyFlags(app.Options, flags, bitLength, name);
                    EqualBytes(original, app.Encode(), name);
                    EqualBytes(modified, (app with { Options = app.Options.UnsetFlags(1).SetFlags(2) }).Encode(), name);
                    break;
                case "kdc-reply-part":
                    KdcReplyPart reply = KdcReplyPart.Decode(original);
                    VerifyFlags(reply.Flags, flags, bitLength, name);
                    EqualBytes(original, reply.Encode(), name);
                    EqualBytes(modified, (reply with { Flags = reply.Flags.UnsetFlags(1).SetFlags(2) }).Encode(), name);
                    break;
                default:
                    throw new InvalidOperationException($"Unknown flag fixture model {model}.");
            }
        }

        VerifyFlagValues();
        VerifyLegacyAndInvalidEncodings();
        VerifyConfiguration();
    }

    private static void VerifyFlags(KerberosFlags actual, byte[] bytes, int bitLength, string name)
    {
        var expected = new KerberosFlags(bytes, bitLength);
        Equal(expected, actual, name);
        Equal(expected.GetHashCode(), actual.GetHashCode(), name);
        Equal(bitLength, actual.BitLength, name);
        Equal(0x4001_0001u, actual.Value, name);
        EqualBytes(bytes, actual.ToByteArray(), name);
        for (int index = 0; index < bitLength; index++)
            Equal((bytes[index / 8] & (0x80 >> (index % 8))) != 0, actual.IsSet(index), name);
        Equal(false, actual.IsSet(bitLength), name);
    }

    private static void VerifyFlagValues()
    {
        const string name = "Flag values";
        KerberosFlags empty = default;
        Equal(new KerberosFlags(Value: 0), empty, name);
        Equal(32, empty.BitLength, name);
        Equal("00000000", Convert.ToHexString(empty.ToByteArray()), name);
        Equal(false, empty.IsSet(-1), name);
        Throws<ArgumentOutOfRangeException>(() => empty.With(32), name);

        byte[] input = [0x40, 0, 0, 0, 0x80];
        var extended = new KerberosFlags(input, 33);
        input[^1] = 0;
        extended.ToByteArray()[^1] = 0;
        KerberosFlags cleared = extended.With(32, false);
        Equal(false, cleared.IsSet(32), name);
        Equal(33, cleared.BitLength, name);
        Equal(extended, cleared.With(32), name);
        Equal(true, extended.IsSet(32), name);
        Equal(false, cleared == new KerberosFlags(extended.Value), name);
        Equal(false, extended == new KerberosFlags([0x40, 0, 0, 0, 0x80], 34), name);

        var updated = extended with { Value = 1 };
        updated.Deconstruct(out uint value);
        Equal(1u, value, name);
        Equal(true, updated.IsSet(31), name);
        Equal(true, updated.IsSet(32), name);
        Throws<ArgumentException>(() => new KerberosFlags([0x40, 0, 0, 0, 0x81], 33), name);
        Throws<ArgumentException>(() => new KerberosFlags([0x40, 0, 0, 0, 0, 0], 33), name);
    }

    private static void VerifyLegacyAndInvalidEncodings()
    {
        var body = new KdcRequestBody("FLAGS.TEST", DateTimeOffset.UnixEpoch, 42, [EncryptionType.Aes128CtsHmacSha1]);
        byte[] legacy = EncodeBodyWithFlags(body, [0x03, 0x02, 0x06, 0x40]);
        KdcRequestBody decoded = KdcRequestBody.Decode(legacy);
        Equal(new KerberosFlags(0x4000_0000), decoded.Options, "Short DER flags");
        EqualBytes((body with { Options = new(0x4000_0000) }).Encode(), decoded.Encode(), "Short DER flags are zero-padded on encode");

        byte[] invalid = EncodeBodyWithFlags(body, [0x03, 0x06, 0x07, 0x40, 0, 0, 0, 0x81]);
        Throws<AsnContentException>(() => KdcRequestBody.Decode(invalid), "Nonzero unused DER bits");
    }

    private static byte[] EncodeBodyWithFlags(KdcRequestBody body, ReadOnlySpan<byte> encodedFlags)
    {
        AsnReader fields = new AsnReader(body.Encode(), AsnEncodingRules.DER).ReadSequence();
        fields.ReadEncodedValue();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                writer.WriteEncodedValue(encodedFlags);
            while (fields.HasData)
                writer.WriteEncodedValue(fields.ReadEncodedValue().Span);
        }
        return writer.Encode();
    }

    private static void VerifyConfiguration()
    {
        KerberosConfiguration config = KerberosConfiguration.Parse("""
            [libdefaults]
            kdc_default_options = 0x000000100102
            forwardable = true
            canonicalize = true
            """);
        const string name = "Configured AS request flags";
        var expected = new KerberosFlags([0, 0, 0, 0x10, 1, 2], 48);
        Equal(expected, config.Defaults.KdcDefaultOptions, name);
        using var client = KerberosClient.WithPassword("user", "FLAGS.TEST", "unused", config);
        KdcRequest request = KdcRequest.Decode(client.CreateAsRequest().Encode());
        Equal(expected.With(1).With(15), request.Body.Options, name);

        const string shortName = "Short configuration JSON flags";
        KerberosConfiguration legacy = KerberosConfiguration.Parse("[libdefaults]\nkdc_default_options = 0x40");
        Equal(new KerberosFlags(0x4000_0000), legacy.Defaults.KdcDefaultOptions, shortName);
        using JsonDocument json = JsonDocument.Parse(legacy.ToJson());
        JsonElement flags = json.RootElement.GetProperty("LibDefaults").GetProperty("KDCDefaultOptions");
        Equal("QA==", flags.GetProperty("Bytes").GetString()!, shortName);
        Equal(8, flags.GetProperty("BitLength").GetInt32(), shortName);
    }

    private static void Equal<T>(T expected, T actual, string name)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"{name}. Expected {expected}, received {actual}.");
    }

    private static void EqualBytes(byte[] expected, byte[] actual, string name)
        => Equal(Convert.ToHexString(expected), Convert.ToHexString(actual), name);

    private static void Throws<TException>(Action action, string name) where TException : Exception
    {
        try { action(); }
        catch (TException) { return; }
        throw new InvalidOperationException($"{name}. Expected {typeof(TException).Name}.");
    }
}
