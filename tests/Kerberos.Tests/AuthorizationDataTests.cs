using System.Formats.Asn1;
using Smb.Kerberos;

internal static class AuthorizationDataTests
{
    public static void Run()
    {
        var fixtures = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "authorization-data.txt"))
            .Select(line => line.Split('\t'))
            .ToDictionary(fields => fields[0], fields => Convert.FromHexString(fields[1]));

        AuthorizationData payload = new AuthorizationData(16500, [0x00, 0x80, 0xff]);
        AuthorizationData empty = new AuthorizationData(16501, []);
        AuthorizationData[] ordered = [payload, empty, new AuthorizationData(16500, [0xaa])];

        Entry("entry-payload", payload);
        Entry("entry-empty", empty);
        Sequence("sequence-ordered", ordered);
        Sequence("sequence-empty", []);
        Conditional("conditional-ordered", new ConditionalAuthorizationData(2, ordered));
        Conditional("conditional-empty", new ConditionalAuthorizationData(0, []));

        KdcIssuedAuthorizationData issued = new KdcIssuedAuthorizationData(new KerberosChecksum(-16500, [0xaa, 0x55]), ordered);
        Issued("issued-both", issued with
        {
            IssuerRealm = "EXAMPLE.TEST",
            Issuer = new PrincipalName(PrincipalNameType.Principal, "synthetic/issuer"),
        });
        Issued("issued-realm-only", issued with { IssuerRealm = "EXAMPLE.TEST" });
        Issued("issued-name-only", issued with { Issuer = new PrincipalName(PrincipalNameType.Unknown, Array.Empty<string>()) });

        KdcIssuedAuthorizationData emptyIssued = new KdcIssuedAuthorizationData(new KerberosChecksum(0, []), []);
        Issued("issued-absent", emptyIssued);
        Issued("issued-empty-realm", emptyIssued with { IssuerRealm = "" });

        Reject(() => AuthorizationData.DecodeEntry(Convert.FromHexString("3004A1020400")), "entry without type");
        Reject(() => AuthorizationData.DecodeEntry(Convert.FromHexString("3005A003020100")), "entry without data");
        Reject(() => AuthorizationData.DecodeEntry(fixtures["sequence-ordered"]), "sequence as entry");
        Reject(() => AuthorizationData.Decode(fixtures["entry-payload"]), "entry as sequence");
        byte[] entryWithTrailingDer = [.. fixtures["entry-payload"], 0x30, 0x00];
        Reject(() => AuthorizationData.DecodeEntry(entryWithTrailingDer), "entry with trailing DER");
        Reject(() => KdcIssuedAuthorizationData.Decode(Convert.FromHexString("3004A3023000")), "issued without checksum");
        Reject(() => KdcIssuedAuthorizationData.Decode(Convert.FromHexString("300DA00B3009A003020100A1020400")), "issued without entries");
        Reject(() => ConditionalAuthorizationData.Decode(Convert.FromHexString("3004A1023000")), "conditional without count");
        Reject(() => ConditionalAuthorizationData.Decode(Convert.FromHexString("3005A003020100")), "conditional without entries");

        void Entry(string name, AuthorizationData expected)
        {
            var der = fixtures[name];
            EqualDer(der, expected.Encode(), name);
            var decoded = AuthorizationData.DecodeEntry(der);
            EqualEntries([expected], [decoded], name);
            EqualDer(der, decoded.Encode(), name);
        }

        void Sequence(string name, IReadOnlyList<AuthorizationData> expected)
        {
            var der = fixtures[name];
            EqualDer(der, AuthorizationData.EncodeSequence(expected), name);
            var decoded = AuthorizationData.Decode(der);
            EqualEntries(expected, decoded, name);
            EqualDer(der, AuthorizationData.EncodeSequence(decoded), name);
        }

        void Conditional(string name, ConditionalAuthorizationData expected)
        {
            var der = fixtures[name];
            EqualDer(der, expected.Encode(), name);
            var decoded = ConditionalAuthorizationData.Decode(der);
            if (decoded.ConditionCount != expected.ConditionCount)
                throw new InvalidOperationException($"Unexpected condition count for {name}.");
            EqualEntries(expected.Entries, decoded.Entries, name);
            EqualDer(der, decoded.Encode(), name);
        }

        void Issued(string name, KdcIssuedAuthorizationData expected)
        {
            var der = fixtures[name];
            EqualDer(der, expected.Encode(), name);
            var decoded = KdcIssuedAuthorizationData.Decode(der);
            if (decoded.Checksum.Type != expected.Checksum.Type ||
                !decoded.Checksum.Value.AsSpan().SequenceEqual(expected.Checksum.Value))
                throw new InvalidOperationException($"Unexpected checksum for {name}.");
            if (decoded.IssuerRealm != expected.IssuerRealm || decoded.Issuer?.Type != expected.Issuer?.Type ||
                (decoded.Issuer is { } issuer && !issuer.Components.SequenceEqual(expected.Issuer!.Components)))
                throw new InvalidOperationException($"Unexpected issuer for {name}.");
            EqualEntries(expected.Entries, decoded.Entries, name);
            EqualDer(der, decoded.Encode(), name);
        }
    }

    private static void EqualEntries(IReadOnlyList<AuthorizationData> expected, IReadOnlyList<AuthorizationData> actual, string name)
    {
        if (expected.Count != actual.Count)
            throw new InvalidOperationException($"Unexpected authorization data entry count for {name}.");
        for (var i = 0; i < expected.Count; i++)
            if (expected[i].Type != actual[i].Type || !expected[i].Data.AsSpan().SequenceEqual(actual[i].Data))
                throw new InvalidOperationException($"Unexpected authorization data entry {i} for {name}.");
    }

    private static void EqualDer(byte[] expected, byte[] actual, string name)
    {
        if (!expected.AsSpan().SequenceEqual(actual))
            throw new InvalidOperationException($"Unexpected DER for {name}. Expected {Convert.ToHexString(expected)}, received {Convert.ToHexString(actual)}.");
    }

    private static void Reject(Action decode, string name)
    {
        try { decode(); }
        catch (AsnContentException) { return; }
        throw new InvalidOperationException($"Accepted malformed authorization data for {name}.");
    }
}
