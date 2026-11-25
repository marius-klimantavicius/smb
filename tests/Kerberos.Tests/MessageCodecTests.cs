using System.Formats.Asn1;
using Smb.Kerberos;

internal static class MessageCodecTests
{
    internal static void Run()
    {
        CheckApplicationReplyError();
        CheckProtectedBodies();
    }

    private static void CheckApplicationReplyError()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Reference", "krb-errors.txt");
        foreach (string line in File.ReadLines(path))
        {
            string[] fixture = line.Split('\t', 3);
            if (fixture[0] is not ("text" or "populated"))
                continue;

            byte[] encoding = Convert.FromHexString(fixture[1]);
            var expectedCode = fixture[0] == "text" ? KerberosErrorCode.Generic : KerberosErrorCode.PreauthenticationRequired;
            KerberosException error = Throws<KerberosException>(() => ApplicationReply.Decode(encoding));
            Equal(expectedCode, error.Code);
            Equal(fixture[2], error.Message);
            var protocolError = error.ProtocolError ?? throw new InvalidOperationException("Missing AP-REP protocol error.");
            Equal(expectedCode, protocolError.Code);
            Equal(fixture[1].ToUpperInvariant(), Convert.ToHexString(protocolError.Encode()));

            Throws<AsnContentException>(() => ApplicationReply.Decode(encoding.AsMemory(0, encoding.Length - 1)));
            byte[] trailing = [.. encoding, 0x00];
            Throws<AsnContentException>(() => ApplicationReply.Decode(trailing));
        }
    }

    private static void CheckProtectedBodies()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Reference", "protected-message-bodies.txt");
        var fixtures = File.ReadLines(path).Where(line => !line.StartsWith('#'))
            .Select(line => line.Split(' ')).ToDictionary(row => row[0]);
        var body = new ProtectedMessageBody("hello"u8.ToArray(), new HostAddress(2, [192, 0, 2, 1]))
        {
            Timestamp = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero)
        };
        var checksum = new KerberosChecksum(1, "1234"u8.ToArray());
        (string Name, int? Microseconds, long? SequenceNumber)[] cases =
        [
            ("omitted", null, null),
            ("omitted", 0, 0),
            ("nonzero-microseconds", 7, 0),
            ("nonzero-sequence", 0, 7),
            ("nonzero-both", 7, 7)
        ];
        foreach (var (name, microseconds, sequenceNumber) in cases)
        {
            string[] fixture = fixtures[name];
            var input = body with { Microseconds = microseconds, SequenceNumber = sequenceNumber };
            Equal(fixture[1].ToUpperInvariant(), Convert.ToHexString(input.EncodePrivate()));
            Equal(fixture[2].ToUpperInvariant(), Convert.ToHexString(new KerberosSafeMessage(5, input, checksum).Encode()));

            var decodedPrivate = ProtectedMessageBody.DecodePrivate(Convert.FromHexString(fixture[1]));
            var decodedSafe = KerberosSafeMessage.Decode(Convert.FromHexString(fixture[2]));
            (int?, long?) expectedFields = (microseconds == 0 ? null : microseconds, sequenceNumber == 0 ? null : sequenceNumber);
            Equal(expectedFields, (decodedPrivate.Microseconds, decodedPrivate.SequenceNumber));
            Equal(expectedFields, (decodedSafe.Body.Microseconds, decodedSafe.Body.SequenceNumber));
        }

        string[] presentZero = fixtures["present-zero"];
        var privateBody = ProtectedMessageBody.DecodePrivate(Convert.FromHexString(presentZero[1]));
        var safe = KerberosSafeMessage.Decode(Convert.FromHexString(presentZero[2]));
        Equal(((int?)0, (long?)0), (privateBody.Microseconds, privateBody.SequenceNumber));
        Equal(((int?)0, (long?)0), (safe.Body.Microseconds, safe.Body.SequenceNumber));
        Equal(fixtures["omitted"][1].ToUpperInvariant(), Convert.ToHexString(privateBody.EncodePrivate()));
        Equal(fixtures["omitted"][2].ToUpperInvariant(), Convert.ToHexString(safe.Encode()));
    }

    private static T Throws<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T exception) { return exception; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"Expected {expected}, received {actual}.");
    }
}
