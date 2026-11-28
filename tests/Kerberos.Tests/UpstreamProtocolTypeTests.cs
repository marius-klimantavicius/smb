using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana;

public static class UpstreamProtocolTypeTests
{
    private const string Realm = "ATHENA.MIT.EDU";
    private static readonly DateTimeOffset Time = new DateTimeOffset(1994, 6, 10, 6, 3, 17, TimeSpan.Zero);

    [Fact]
    public static void MatchesUpstreamProtocolTypeFixtures()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Reference", "types-upstream.txt");
        var vectors = File.ReadLines(path).Select(line => line.Split('\t'))
            .ToDictionary(fields => fields[0], fields => Convert.FromHexString(fields[1]));

        CheckAuthenticators(KerberosTestFixtures.Hex("authenticator"), vectors);
        CheckAuthorizationData(vectors);
        CheckEncryptedData(vectors["enc_data"], 5);
        CheckEncryptedData(KerberosTestFixtures.Hex("enc-data-large-kvno"), -16_777_216);
        CheckEncryptedData(KerberosTestFixtures.Hex("enc-data-signed-kvno"), -1);
        CheckKey(EncryptionKey.Decode(vectors["keyblock"]));
        CheckHostAddresses();
        CheckFlags();
        CheckPreauthentication(vectors);
        CheckEncryptionTypeInfo(vectors);
        CheckPrincipalNames();

        var typedData = KerberosTypedData.DecodeSequence(KerberosTestFixtures.Hex("typed-data"));
        Equal(2, typedData.Count, "typed data count");
        foreach (var entry in typedData)
        {
            Equal(PreauthenticationType.PA_SAM_RESPONSE, entry.Type, "typed data type");
            Bytes("pa-data"u8, entry.Data, "typed data value");
        }
    }

    private static void CheckAuthenticators(byte[] encoding, IReadOnlyDictionary<string, byte[]> vectors)
    {
        var authenticator = KerberosAuthenticator.Decode(encoding);
        CheckAuthenticatorRequiredFields(authenticator, "authenticator");
        CheckChecksum(authenticator.Checksum);
        CheckKey(authenticator.Subkey);
        Equal(17L, authenticator.SequenceNumber, "authenticator sequence number");
        Equal(true, authenticator.HasAuthorizationData, "authenticator authorization data present");
        CheckAuthorizationEntries(authenticator.AuthorizationData);
        Bytes(encoding, authenticator.Encode(), "authenticator DER");

        foreach (var name in new[] { "authenticatorOptionalsEmpty", "authenticatorOptionalsNULL" })
        {
            var wire = vectors[name];
            authenticator = KerberosAuthenticator.Decode(wire);
            CheckAuthenticatorRequiredFields(authenticator, name);
            Equal<KerberosChecksum?>(null, authenticator.Checksum, $"{name} checksum");
            Equal<EncryptionKey?>(null, authenticator.Subkey, $"{name} subkey");
            Equal(0L, authenticator.SequenceNumber, $"{name} sequence number");
            Equal(false, authenticator.HasAuthorizationData, $"{name} authorization data present");
            Equal(0, authenticator.AuthorizationData.Count, $"{name} authorization data count");
            Bytes(wire, authenticator.Encode(), $"{name} DER");
        }
    }

    private static void CheckAuthenticatorRequiredFields(KerberosAuthenticator value, string name)
    {
        Equal(PVNO, value.Version, $"{name} version");
        Equal(Realm, value.Realm, $"{name} realm");
        CheckPrincipal(value.Client, ["hftsai", "extra"], $"{name} client");
        Equal(123456, value.Microseconds, $"{name} microseconds");
        Equal(Time, value.Time, $"{name} time");
    }

    private static void CheckAuthorizationData(IReadOnlyDictionary<string, byte[]> vectors)
    {
        CheckAuthorizationEntries(AuthorizationData.Decode(vectors["authorization_data"]));
        var issued = KdcIssuedAuthorizationData.Decode(vectors["ad_kdcissued"]);
        CheckChecksum(issued.Checksum);
        Equal(Realm, issued.IssuerRealm, "issuing realm");
        CheckPrincipal(issued.Issuer, ["hftsai", "extra"], "issuer");
        CheckAuthorizationEntries(issued.Entries);
    }

    private static void CheckAuthorizationEntries(IReadOnlyList<AuthorizationData> entries)
    {
        Equal(2, entries.Count, "authorization data count");
        foreach (var entry in entries)
        {
            Equal(AuthorizationDataType.ADIfRelevant, entry.Type, "authorization data type");
            Bytes("foobar"u8, entry.Data, "authorization data value");
        }
    }

    private static void CheckChecksum(KerberosChecksum? checksum)
    {
        Equal(1, checksum?.Type, "checksum type");
        Bytes("1234"u8, checksum?.Value, "checksum value");
    }

    private static void CheckKey(EncryptionKey? key)
    {
        Equal(1, (int?)key?.Type, "encryption key type");
        Bytes("12345678"u8, key?.Value, "encryption key value");
    }

    private static void CheckEncryptedData(byte[] encoding, int goKeyVersion)
    {
        var data = EncryptedData.Decode(encoding);
        Equal(0, (int)data.Type, "encrypted data type");
        Equal(unchecked((uint)goKeyVersion), data.KeyVersion, $"encrypted data KVNO {goKeyVersion}");
        Bytes("krbASN.1 test message"u8, data.Cipher, "encrypted data cipher");
        Bytes(encoding, data.Encode(), "encrypted data DER");
    }

    private static void CheckHostAddresses()
    {
        foreach (var (endpoint, type, hex) in new (string, int, string)[]
        {
            ("192.168.1.100:1234", AddressType.IPv4, "c0a80164"),
            ("127.0.0.1:1234", AddressType.IPv4, "7f000001"),
            ("[fe80::1cf3:b43b:df29:d43e]:1234", AddressType.IPv6, "fe800000000000001cf3b43bdf29d43e"),
        })
        {
            var address = HostAddress.Parse(endpoint);
            Equal(type, address.Type, $"{endpoint} address type");
            Bytes(Convert.FromHexString(hex), address.Address, $"{endpoint} address value");
        }
    }

    private static void CheckFlags()
    {
        var flags = default(KerberosFlags).With(FlagIndex.Forwardable).With(FlagIndex.RenewableOK);
        Bytes([64, 0, 0, 16], flags.ToByteArray(), "set flag bytes");
        Bytes([64, 0, 0, 0], flags.With(FlagIndex.RenewableOK, false).ToByteArray(), "unset flag bytes");
        flags = flags.With(FlagIndex.Proxiable, false);
        Equal(true, flags.IsSet(FlagIndex.Forwardable), "forwardable flag");
        Equal(true, flags.IsSet(FlagIndex.RenewableOK), "renewable-ok flag");
        Equal(false, flags.IsSet(FlagIndex.Proxiable), "proxiable flag");
    }

    private static void CheckPreauthentication(IReadOnlyDictionary<string, byte[]> vectors)
    {
        var sequence = PreauthenticationData.DecodeSequence(vectors["padata_sequence"]);
        Equal(2, sequence.Count, "PA-DATA count");
        foreach (var entry in sequence)
        {
            Equal(PreauthenticationType.PA_SAM_RESPONSE, entry.Type, "PA-DATA type");
            Bytes("pa-data"u8, entry.Value, "PA-DATA value");
        }
        Equal(0, PreauthenticationData.DecodeSequence(vectors["padataSequenceEmpty"]).Count, "empty PA-DATA count");

        foreach (var (name, microseconds) in new (string, int?)[]
        {
            ("pa_enc_ts", 123456), ("pa_enc_tsNoUsec", null),
        })
        {
            var timestamp = PreauthenticationTimestamp.Decode(vectors[name]);
            Equal(Time, timestamp.Time, $"{name} time");
            Equal(microseconds, timestamp.Microseconds, $"{name} microseconds");
            Bytes(vectors[name], timestamp.Encode(), $"{name} DER");
        }
    }

    private static void CheckEncryptionTypeInfo(IReadOnlyDictionary<string, byte[]> vectors)
    {
        foreach (var (name, count) in new (string, int)[]
        {
            ("etype_info", 3), ("etype_infoOnly1", 1), ("etype_infoNoInfo", 0),
        })
        {
            var entries = EncryptionTypeInfoEntry.DecodeSequence(vectors[name]);
            Equal(count, entries.Count, $"{name} count");
            for (var index = 0; index < entries.Count; index++)
            {
                var entry = entries[index];
                Equal(index, (int)entry.Type, $"{name} entry {index} type");
                if (index == 1)
                    Equal<byte[]?>(null, entry.Salt, $"{name} entry {index} salt");
                else
                    Bytes(index == 0 ? "Morton's #0"u8 : "Morton's #2"u8, entry.Salt, $"{name} entry {index} salt");
            }
        }

        string?[] salts = ["Morton's #0", null, "Morton's #2"];
        byte[][] parameters = ["s2k: 0"u8.ToArray(), "s2k: 1"u8.ToArray(), "s2k: 2"u8.ToArray()];
        foreach (var (name, count) in new (string, int)[] { ("etype_info2", 3), ("etype_info2Only1", 1) })
        {
            var entries = EncryptionTypeInfo2Entry.DecodeSequence(vectors[name]);
            Equal(count, entries.Count, $"{name} count");
            for (var index = 0; index < entries.Count; index++)
            {
                var entry = entries[index];
                Equal(index, (int)entry.Type, $"{name} entry {index} type");
                Equal(salts[index], entry.Salt, $"{name} entry {index} salt");
                Bytes(parameters[index], entry.Parameters, $"{name} entry {index} parameters");
            }
        }
    }

    private static void CheckPrincipalNames()
    {
        var principal = new PrincipalName(PrincipalNameType.Principal, ["firststring", "secondstring"]);
        Equal("TEST.GOKRB5firststringsecondstring", principal.GetSalt("TEST.GOKRB5"), "default salt");
        foreach (var (input, realm, components) in new (string, string, string[])[]
        {
            ("HTTP/www.example.com@REALM.COM", "REALM.COM", ["HTTP", "www.example.com"]),
            ("HTTP/www.example.com", "", ["HTTP", "www.example.com"]),
            ("www.example.com@REALM.COM", "REALM.COM", ["www.example.com"]),
        })
        {
            var (name, parsedRealm) = PrincipalName.Parse(input);
            Equal(realm, parsedRealm, $"{input} realm");
            CheckPrincipal(name, components, input);
        }
    }

    private static void CheckPrincipal(PrincipalName? name, string[] components, string field)
    {
        Equal(PrincipalNameType.Principal, name?.Type, $"{field} name type");
        if (!name!.Components.SequenceEqual(components, StringComparer.Ordinal))
            throw new InvalidOperationException($"{field}: expected name components [{string.Join(", ", components)}], received [{string.Join(", ", name.Components)}].");
    }

    private static void Equal<T>(T expected, T actual, string field)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"{field}: expected {expected}, received {actual}.");
    }

    private static void Bytes(ReadOnlySpan<byte> expected, byte[]? actual, string field)
    {
        if (actual is null || !expected.SequenceEqual(actual))
            throw new InvalidOperationException($"{field}: expected {Convert.ToHexString(expected)}, received {(actual is null ? "null" : Convert.ToHexString(actual))}.");
    }
}
