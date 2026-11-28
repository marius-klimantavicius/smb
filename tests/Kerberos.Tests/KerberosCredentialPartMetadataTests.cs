using System.Formats.Asn1;
using Smb.Kerberos;

public static class KerberosCredentialPartMetadataTests
{
    private const string Realm = "ATHENA.MIT.EDU";
    private static readonly DateTimeOffset SampleTime = new DateTimeOffset(1994, 6, 10, 6, 3, 17, TimeSpan.Zero);

    [Fact]
    public static void DecodesKrbCredMetadata()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Reference", "krb-cred-metadata.txt");
        var fixtures = File.ReadLines(path).Where(line => !line.StartsWith('#'))
            .Select(line => line.Split('\t')).ToDictionary(parts => parts[0], parts => Convert.FromHexString(parts[1]));

        var fullInput = fixtures["full"];
        var full = KerberosCredentialPartMetadata.Decode(fullInput);
        CheckPinnedKeyValues(fullInput, "full");
        Array.Clear(fullInput);
        Check(full.TicketInfo.Count == 2, "full ticket count");
        Check(full.Nonce == 42 && full.Timestamp == SampleTime && full.Microseconds == 123456, "full nonce and time");
        AssertAddress(full.Sender, 2, "12D00023", "full sender");
        AssertAddress(full.Recipient, 2, "12D00023", "full recipient");
        foreach (var info in full.TicketInfo)
            CheckFullInfo(info);

        var omittedInput = fixtures["optional-omitted"];
        var omitted = KerberosCredentialPartMetadata.Decode(omittedInput);
        CheckPinnedKeyValues(omittedInput, "optional-omitted");
        Check(omitted.TicketInfo.Count == 2, "optional-omitted ticket count");
        Check(omitted.Nonce == 0 && omitted.Timestamp == default && omitted.Microseconds == 0, "omitted part scalars");
        Check(omitted.Sender is null && omitted.Recipient is null, "omitted part addresses");
        var bare = omitted.TicketInfo[0];
        Check((int)bare.KeyType == 1, "key type on minimal entry");
        Check(bare.ClientRealm == "" && bare.ServiceRealm == "", "omitted realms");
        Check(bare.Client is null && bare.Service is null, "omitted principals");
        Check(bare.Flags is null && bare.Addresses is null, "omitted bit string and address list");
        Check(bare.AuthTime == default && bare.StartTime == default && bare.EndTime == default && bare.RenewUntil == default,
            "omitted entry times");
        CheckFullInfo(omitted.TicketInfo[1]);

        var empty = KerberosCredentialPartMetadata.Decode(fixtures["explicit-empty"]);
        Check(empty.TicketInfo.Count == 2, "explicit-empty ticket count");
        Check(empty.Nonce == 0 && empty.Microseconds == 0 && empty.Timestamp == default, "explicit zero part integers");
        AssertAddress(empty.Sender, 0, "", "explicit empty sender bytes");
        AssertAddress(empty.Recipient, 2, "C0000202", "distinct recipient");
        var emptyInfo = empty.TicketInfo[0];
        Check((int)emptyInfo.KeyType == -42, "unknown signed key algorithm");
        Check(emptyInfo.ClientRealm == "" && emptyInfo.ServiceRealm == "" && emptyInfo.AuthTime == default,
            "explicit empty realms and zero time");
        Check(emptyInfo.Client is { Type: PrincipalNameType.Unknown, Components.Count: 0 } &&
              emptyInfo.Service is { Type: PrincipalNameType.Unknown, Components.Count: 0 }, "explicit empty principals");
        Check(emptyInfo.Flags is { BitLength: 0, Bytes.IsEmpty: true }, "explicit empty bit string");
        Check(emptyInfo.Addresses is { Count: 0 }, "explicit empty address list");
        var shortFlags = empty.TicketInfo[1];
        Check(shortFlags.ServiceRealm == "SERVICE.EXAMPLE", "IA5String service realm");
        Check(shortFlags.Flags is { BitLength: 3 } bits && bits.Bytes.AsSpan().SequenceEqual(new byte[] { 0xa0 }),
            "short bit string and unused bits");
        Check(shortFlags.Addresses is { Count: 2 }, "mixed address list");
        AssertAddress(shortFlags.Addresses![0], 2, "C0000201", "ordered IPv4 address");
        AssertAddress(shortFlags.Addresses![1], 24, "20010DB8000000000000000000000001", "ordered IPv6 address");

        var noEntries = KerberosCredentialPartMetadata.Decode(fixtures["empty-ticket-info"]);
        Check(noEntries.TicketInfo.Count == 0 && noEntries.Nonce == uint.MaxValue && noEntries.Microseconds == -1,
            "empty ticket-info sequence and signed Go integers");

        var inertPayload = Convert.FromHexString("7D183016A01430123010A00E300CA003020100A105040300A5FF");
        var inertInfo = KerberosCredentialPartMetadata.Decode(inertPayload).TicketInfo.Single();
        Check((int)inertInfo.KeyType == 0, "algorithm identifier with an inert nonempty octet string");

        Rejects("7D023000", "missing ticket-info");
        Rejects("7D08 3006 A004 3002 3000", "missing required key");
        Rejects("7D11 300F A00D 300B 3009 A007 3005 A003 020100", "missing key value");
        Rejects("7D15 3013 A011 300F 300D A00B 3009 A003 020100 A102 0500", "key value with wrong ASN.1 type");
        Rejects("7D06 3004 A002 3000 00", "trailing data");
        Rejects("7C06 3004 A002 3000", "wrong application tag");
    }

    private static void CheckPinnedKeyValues(ReadOnlyMemory<byte> encoding, string fixture)
    {
        var body = KerberosAsn.ReadApplication(encoding, KerberosIana.ApplicationTag.EncKrbCredPart);
        var entries = KerberosAsn.Read(body, 0, static field => field.ReadSequence());
        for (var index = 0; index < 2; index++)
        {
            var entry = entries.ReadSequence();
            var key = KerberosAsn.Read(entry, 0, EncryptionKey.Read);
            Check((int)key.Type == 1 && key.Value.AsSpan().SequenceEqual("12345678"u8),
                $"{fixture} ticket {index + 1} synthetic key field");
        }
        entries.ThrowIfNotEmpty();
    }

    private static void CheckFullInfo(KerberosCredentialInfoMetadata info)
    {
        Check((int)info.KeyType == 1, "key algorithm");
        Check(info.ClientRealm == Realm && info.ServiceRealm == Realm, "full realms");
        foreach (var name in new[] { info.Client, info.Service })
            Check(name is { Type: PrincipalNameType.Principal } && name.Components.SequenceEqual(["hftsai", "extra"]),
                "full principal");
        Check(info.Flags is { BitLength: 32 } bits && Convert.ToHexString(bits.Bytes.AsSpan()) == "FEDCBA98", "full flags");
        Check(info.AuthTime == SampleTime && info.StartTime == SampleTime && info.EndTime == SampleTime &&
              info.RenewUntil == SampleTime, "full entry times");
        Check(info.Addresses is { Count: 2 }, "full address count");
        foreach (var address in info.Addresses!)
            AssertAddress(address, 2, "12D00023", "full client address");
    }

    private static void AssertAddress(KerberosCredentialAddress? address, int type, string octets, string field)
        => Check(address is { } value && value.Type == type && Convert.ToHexString(value.Address.AsSpan()) == octets, field);

    private static void Rejects(string hex, string field)
    {
        try { KerberosCredentialPartMetadata.Decode(Convert.FromHexString(hex.Replace(" ", ""))); }
        catch (AsnContentException) { return; }
        throw new InvalidOperationException($"Credential metadata accepted {field}.");
    }

    private static void Check(bool condition, string field)
    {
        if (!condition)
            throw new InvalidOperationException($"Unexpected credential metadata for {field}.");
    }
}
