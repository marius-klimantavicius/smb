using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.KeyUsage;

internal static class GssMessageTokenTests
{
    // Public gokrb5 v8.4.4 GSS-API challenge and reply fixture values.
    private const ulong AcceptorSequence = 0x575E85D6;
    private const string UnexpectedDirection = "Unexpected GSS message token direction.";
    private static readonly EncryptionKey FixtureKey = new(EncryptionType.Aes128CtsHmacSha1,
        Convert.FromHexString("14F9BDE6B50EC508201A97F74C4E5BD3"));
    private static readonly EncryptionKey WrongKey = new(EncryptionType.Aes128CtsHmacSha1,
        Convert.FromHexString("14F9BDE6B50EC508201A97F74C4EFFFF"));
    private static readonly byte[] MicPayload = [0xDE, 0xAD, 0xBE, 0xEF];
    private static readonly byte[] WrapPayload = [0x01, 0x01, 0x00, 0x00];

    internal static void Run()
    {
        Equal(16, GssWrapToken.HeaderLength, "GSS message token header length");
        CheckMicReference("acceptor", new(GssTokenFlags.SentByAcceptor, AcceptorSequence,
            Convert.FromHexString("C34D12BA3E5B1B1310CD9CB3")), GSSAPI_ACCEPTOR_SIGN);
        CheckMicReference("initiator", new(GssTokenFlags.None, 0,
            Convert.FromHexString("9649CA09D2F1BC51FF6E5CA3")), GSSAPI_INITIATOR_SIGN);
        CheckWrapReference("acceptor", new(GssTokenFlags.SentByAcceptor, 0, AcceptorSequence, WrapPayload,
            Convert.FromHexString("853B728D5268525A1386C19F")), GSSAPI_ACCEPTOR_SEAL);
        CheckWrapReference("initiator", new(GssTokenFlags.None, 0, 0, WrapPayload,
            Convert.FromHexString("79A033510B6F127212242B97")), GSSAPI_INITIATOR_SEAL);
        CheckVerificationFailures();
        CheckMissingFields();
        CheckEmptyPayloads();
    }

    private static void CheckMicReference(string direction, GssMicToken reference, uint usage)
    {
        string name = $"MIC {direction}";
        byte[] wire = Fixture($"gss-mic-{direction}");
        bool fromAcceptor = reference.Flags == GssTokenFlags.SentByAcceptor;

        GssMicToken decoded = GssMicToken.Decode(wire, fromAcceptor);
        CheckMicFields(reference, decoded, $"{name} decoded");
        Equal(GssWrapToken.HeaderLength, wire.Length - decoded.Checksum.Length, $"{name} header length");
        Throws<FormatException>(() => GssMicToken.Decode(wire, !fromAcceptor), UnexpectedDirection, $"{name} decode");
        Equal(true, decoded.Verify(MicPayload, FixtureKey, usage), $"{name} verification");
        Equal(GssStatus.Complete, decoded.VerifyStatus(MicPayload, FixtureKey, usage), $"{name} verification status");

        Bytes(wire, reference.Encode(), $"{name} reference encoding");
        Bytes(wire, decoded.Encode(), $"{name} re-encoding");
        GssMicToken created = fromAcceptor
            ? GssMicToken.Create(MicPayload, FixtureKey, usage, reference.Flags, reference.SequenceNumber)
            : GssMicToken.Create(MicPayload, FixtureKey);
        CheckMicFields(reference, created, $"{name} created");
        Bytes(wire, created.Encode(), $"{name} created encoding");
    }

    private static void CheckWrapReference(string direction, GssWrapToken reference, uint usage)
    {
        string name = $"Wrap {direction}";
        byte[] wire = Fixture($"gss-wrap-{direction}");
        bool fromAcceptor = reference.Flags == GssTokenFlags.SentByAcceptor;

        GssWrapToken decoded = GssWrapToken.Decode(wire, fromAcceptor);
        CheckWrapFields(reference, decoded, $"{name} decoded");
        Equal(GssWrapToken.HeaderLength, wire.Length - decoded.Payload.Length - decoded.ChecksumLength, $"{name} header length");
        Throws<FormatException>(() => GssWrapToken.Decode(wire, !fromAcceptor), UnexpectedDirection, $"{name} decode");
        Equal(true, decoded.Verify(FixtureKey, usage), $"{name} verification");
        Equal(GssStatus.Complete, decoded.VerifyStatus(FixtureKey, usage), $"{name} verification status");

        Bytes(wire, reference.Encode(), $"{name} reference encoding");
        Bytes(wire, decoded.Encode(), $"{name} re-encoding");
        GssWrapToken created = fromAcceptor
            ? GssWrapToken.Create(WrapPayload, FixtureKey, usage, reference.Flags, reference.SequenceNumber)
            : GssWrapToken.Create(WrapPayload, FixtureKey);
        CheckWrapFields(reference, created, $"{name} created");
        Bytes(wire, created.Encode(), $"{name} created encoding");
    }

    private static void CheckVerificationFailures()
    {
        GssMicToken mic = GssMicToken.Decode(Fixture("gss-mic-acceptor"), true);
        Equal(false, mic.Verify(MicPayload, FixtureKey, GSSAPI_INITIATOR_SIGN), "MIC wrong usage");
        Equal(GssStatus.BadSignature, mic.VerifyStatus(MicPayload, FixtureKey, GSSAPI_INITIATOR_SIGN), "MIC wrong usage status");
        Equal(false, mic.Verify(MicPayload, WrongKey, GSSAPI_ACCEPTOR_SIGN), "MIC wrong key");
        Equal(GssStatus.BadSignature, mic.VerifyStatus(MicPayload, WrongKey, GSSAPI_ACCEPTOR_SIGN), "MIC wrong key status");

        GssWrapToken wrap = GssWrapToken.Decode(Fixture("gss-wrap-acceptor"), true);
        Equal(false, wrap.Verify(FixtureKey, GSSAPI_INITIATOR_SEAL), "Wrap wrong usage");
        Equal(GssStatus.BadSignature, wrap.VerifyStatus(FixtureKey, GSSAPI_INITIATOR_SEAL), "Wrap wrong usage status");
        Equal(false, wrap.Verify(WrongKey, GSSAPI_ACCEPTOR_SEAL), "Wrap wrong key");
        Equal(GssStatus.BadSignature, wrap.VerifyStatus(WrongKey, GSSAPI_ACCEPTOR_SEAL), "Wrap wrong key status");
    }

    private static void CheckMissingFields()
    {
        const string missingMicChecksum = "Missing GSS MIC checksum.";
        const string missingWrapChecksum = "Missing GSS Wrap checksum.";
        const string missingWrapPayload = "Missing GSS Wrap payload.";
        GssMicToken mic = GssMicToken.Decode(Fixture("gss-mic-initiator"), false);
        GssWrapToken wrap = GssWrapToken.Decode(Fixture("gss-wrap-initiator"), false);

        foreach (byte[]? checksum in new byte[]?[] { null, [] })
        {
            GssMicToken unsignedMic = mic with { Checksum = checksum! };
            GssWrapToken unsignedWrap = wrap with { Checksum = checksum! };
            Throws<InvalidOperationException>(() => unsignedMic.Encode(), missingMicChecksum, "MIC encode without checksum");
            Throws<InvalidOperationException>(() => unsignedWrap.Encode(), missingWrapChecksum, "Wrap encode without checksum");
            Equal(GssStatus.DefectiveToken, unsignedMic.VerifyStatus(MicPayload, FixtureKey, GSSAPI_INITIATOR_SIGN), "MIC unsigned status");
            Equal(GssStatus.DefectiveToken, unsignedWrap.VerifyStatus(FixtureKey, GSSAPI_INITIATOR_SEAL), "Wrap unsigned status");
        }

        GssWrapToken withoutPayload = wrap with { Payload = null! };
        Throws<InvalidOperationException>(() => withoutPayload.Encode(), missingWrapPayload, "Wrap encode without payload");
        Equal(GssStatus.DefectiveToken, withoutPayload.VerifyStatus(FixtureKey, GSSAPI_INITIATOR_SEAL), "Wrap missing payload status");

        byte[] micHeader = Convert.FromHexString("040400FFFFFFFFFF0000000000000000");
        Throws<FormatException>(() => GssMicToken.Decode(micHeader, false), missingMicChecksum, "MIC decode without checksum");
        byte[] wrapHeader = Convert.FromHexString("050400FF000000000000000000000000");
        Throws<FormatException>(() => GssWrapToken.Decode(wrapHeader, false), "Invalid GSS Wrap checksum length.", "Wrap decode without checksum");
    }

    private static void CheckEmptyPayloads()
    {
        GssMicToken mic = GssMicToken.Decode(GssMicToken.Create([], FixtureKey).Encode(), false);
        Equal(true, mic.Verify([], FixtureKey, GSSAPI_INITIATOR_SIGN), "MIC empty message verification");
        GssWrapToken wrap = GssWrapToken.Decode(GssWrapToken.Create([], FixtureKey).Encode(), false);
        Equal(0, wrap.Payload.Length, "Wrap empty decoded payload length");
        Equal(true, wrap.Verify(FixtureKey, GSSAPI_INITIATOR_SEAL), "Wrap empty payload verification");
    }

    private static void CheckMicFields(GssMicToken expected, GssMicToken actual, string name)
    {
        Equal(expected.Flags, actual.Flags, $"{name} flags");
        Equal(expected.SequenceNumber, actual.SequenceNumber, $"{name} sequence number");
        Bytes(expected.Checksum, actual.Checksum, $"{name} checksum");
    }

    private static void CheckWrapFields(GssWrapToken expected, GssWrapToken actual, string name)
    {
        Equal(expected.Flags, actual.Flags, $"{name} flags");
        Equal(12, actual.ChecksumLength, $"{name} EC");
        Equal(expected.RotationCount, actual.RotationCount, $"{name} RRC");
        Equal(expected.SequenceNumber, actual.SequenceNumber, $"{name} sequence number");
        Bytes(expected.Payload, actual.Payload, $"{name} payload");
        Bytes(expected.Checksum, actual.Checksum, $"{name} checksum");
    }

    private static byte[] Fixture(string name) => Convert.FromHexString(File.ReadAllText(
        Path.Combine(AppContext.BaseDirectory, "Reference", name + ".hex")).Trim());

    private static void Bytes(byte[] expected, byte[] actual, string name) =>
        Equal(Convert.ToHexString(expected), Convert.ToHexString(actual), name);

    private static void Equal<T>(T expected, T actual, string name)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"{name}: expected {expected}, received {actual}.");
    }

    private static void Throws<T>(Action operation, string message, string name) where T : Exception
    {
        try { operation(); }
        catch (T exception)
        {
            Equal(message, exception.Message, name);
            return;
        }
        throw new InvalidOperationException($"{name}: expected {typeof(T).Name}.");
    }
}
