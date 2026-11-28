using System.Formats.Asn1;
using System.Globalization;
using Smb.Kerberos;

public static class TicketSequenceTests
{
    [Fact]
    public static void MatchesPinnedTicketSequenceFixtures()
    {
        var fixture = Ticket.Decode(KerberosTestFixtures.Hex("ticket"));
        var reference = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "ticket-sequence.txt"))
            .Select(line => line.Split('\t'))
            .ToDictionary(fields => fields[0], fields => fields[1..]);

        var shortTicket = SyntheticEnvelope(74, 0x01);
        var longTicket = SyntheticEnvelope(75, 0x02);
        Ticket[] ordered = [longTicket, fixture, shortTicket];
        var empty = CheckRaw("nil", null);
        CheckDer("nil-default", empty.Encode());
        CheckRaw("empty", []);
        var single = CheckRaw("fixture", [fixture]);
        CheckDer("fixture-default", single.Encode());
        CheckRaw("length-127", [shortTicket]);
        CheckRaw("length-128", [longTicket]);
        var multiple = CheckRaw("ordered", ordered);

        var additionalTicketsTag = new Asn1Tag(TagClass.ContextSpecific, 11, isConstructed: true);
        var retagged = multiple with { Tag = additionalTicketsTag };
        var encodedWrapper = retagged.Encode();
        CheckDer("retagged", encodedWrapper);
        var withFullBytes = retagged with { FullBytes = new byte[] { 0x05, 0x00 } };
        CheckDer("with-full-bytes", withFullBytes.Encode());

        var body = new KdcRequestBody("TEST", new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero),
            42, [EncryptionType.Aes128CtsHmacSha1]);
        CheckDer("kdc-empty", body.Encode());
        var encodedBody = (body with { AdditionalTickets = ordered }).Encode();
        CheckDer("kdc-ordered", encodedBody);
        var decodedBody = KdcRequestBody.Decode(encodedBody);
        CheckDer("kdc-ordered", decodedBody.Encode());
        if (!Ticket.EncodeSequence(decodedBody.AdditionalTickets).Bytes.Span.SequenceEqual(multiple.Bytes.Span))
            throw new InvalidOperationException("The KDC body did not retain the ticket sequence.");

        Asn1RawValue CheckRaw(string label, IReadOnlyList<Ticket>? tickets)
        {
            var raw = Ticket.EncodeSequence(tickets);
            var expected = reference[label];
            var expectedTag = new Asn1Tag((TagClass)(int.Parse(expected[0], CultureInfo.InvariantCulture) << 6),
                int.Parse(expected[2], CultureInfo.InvariantCulture), bool.Parse(expected[1]));
            if (raw.Tag != expectedTag || DescribeBytes(raw.Bytes) != expected[3] || DescribeBytes(raw.FullBytes) != expected[4])
                throw new InvalidOperationException($"Ticket sequence '{label}' differs from the Go raw value.");
            return raw;
        }

        void CheckDer(string label, ReadOnlySpan<byte> actual)
        {
            if (!actual.SequenceEqual(Convert.FromHexString(reference[label].Single())))
                throw new InvalidOperationException($"Ticket sequence '{label}' differs from the Go encoding.");
        }
    }

    private static string DescribeBytes(ReadOnlyMemory<byte> bytes) => bytes.Equals(default(ReadOnlyMemory<byte>))
        ? "nil"
        : Convert.ToHexString(bytes.Span);

    private static Ticket SyntheticEnvelope(int length, byte marker)
    {
        var cipher = new byte[length];
        Array.Fill(cipher, marker);
        return new Ticket(5, "TEST", new PrincipalName(PrincipalNameType.Principal, "svc"),
            new EncryptedData(EncryptionType.Aes128CtsHmacSha1, 1, cipher));
    }
}
