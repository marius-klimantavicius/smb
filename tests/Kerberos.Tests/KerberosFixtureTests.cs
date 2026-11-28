using System.Globalization;
using System.Net;
using System.Text;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;
using static KerberosTestFixtures;

public static class KerberosFixtureTests
{
    [Fact]
    public static void MatchesPinnedIanaRegistry()
    {
        KerberosIanaTests.Run();
    }

    [Fact]
    public static async Task CreatesClientWithFileCachePrincipalAsync()
    {
        await using var client = KerberosClient.FromCredentialCache(Cache(), new KerberosConfiguration());
        Assert.Equal("testuser1", client.Principal.ToString());
    }

    [Fact]
    public static void ReadsAndReencodesLegacyFileFormats()
    {
        byte[]? reencodedVersionOne = null;
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "legacy-formats.txt")))
        {
            var pair = line.Split(' ', 2);
            var keytabVersionOne = pair[0].StartsWith("keytab-v1", StringComparison.Ordinal);
            if (!BitConverter.IsLittleEndian && (keytabVersionOne || pair[0] is "ccache-v1" or "ccache-v2"))
                continue;
            var encoding = Convert.FromHexString(pair[1]);
            if (pair[0] == "keytab-v1-go-reencoded")
            {
                Bytes(encoding, reencodedVersionOne!);
                Assert.ThrowsAny<FormatException>(() => Keytab.Decode(encoding));
                continue;
            }
            if (keytabVersionOne)
            {
                var legacy = Keytab.Decode(encoding);
                Assert.Equal((byte)1, legacy.Version);
                Assert.Equal("cifs/fixture.example", legacy.Entries[0].Principal.ToString());
                Assert.Equal(257u, legacy.Entries[0].KeyVersion);
                reencodedVersionOne = legacy.Encode();
            }
            else
            {
                var legacy = CredentialCache.Decode(encoding);
                Assert.Equal((byte)(pair[0][^1] - '0'), legacy.Version);
                Assert.Equal("user", legacy.DefaultPrincipal.Principal.ToString());
                Assert.Equal("SMB.TEST", legacy.DefaultPrincipal.Realm);
                Assert.Equal("cifs/fixture.example", legacy.Entries[0].Service.Principal.ToString());
                Assert.Equal(EncryptionType.Aes128CtsHmacSha1, legacy.Entries[0].SessionKey.Type);
            }
        }
    }

    [Fact]
    public static void RoundTripsGoGobIdentityAndOmitsPassword()
    {
        var credential = KerberosCredentials.DecodeGoGob(Hex("credentials-gob"));
        Assert.Equal("alice", credential.Username);
        Assert.Equal("Alice Fixture", credential.DisplayName);
        Assert.Equal("SMB.TEST", credential.Realm);
        Assert.Equal("alice", credential.Principal.ToString());
        Assert.Equal(new DateTimeOffset(2025, 3, 7, 12, 30, 50, TimeSpan.Zero), credential.AuthTime);
        Assert.True(credential.Authenticated);
        Assert.True(credential.IsAuthorized("enabled"));
        Assert.False(credential.IsAuthorized("disabled"));
        Assert.Equal(42, credential.Attributes["number"].GetInt32());
        Assert.Equal("test", credential.Attributes["ou"].GetString()!);
        Assert.Equal(1000L, credential.GetActiveDirectory()!.UserID);
        Assert.Equal("S-1-5-21-1-2-3-513", credential.GetActiveDirectory()!.GroupMembershipSIDs[0]);
        credential.WithPassword("fixture-secret");
        Assert.False(credential.ToJson().Contains("fixture-secret", StringComparison.Ordinal));
        var jsonCredential = KerberosCredentials.Decode(credential.Encode());
        Assert.False(jsonCredential.HasPassword);
        Assert.Equal(credential.SessionId, jsonCredential.SessionId);
        Assert.True(jsonCredential.IsAuthorized("enabled"));
        credential.SetAttribute("list", new[] { 3, 4, 5 });
        credential.SetAttribute("nested", new { Name = "nested", List = new[] { 7, 8 } });
        var encodedCredentials = credential.EncodeGoGob();
        if (Environment.GetEnvironmentVariable("KERBEROS_TEST_WRITE_GOB") is { } gobFile)
            File.WriteAllText(gobFile, Convert.ToHexString(encodedCredentials));
        var gobCredential = KerberosCredentials.DecodeGoGob(encodedCredentials);
        Assert.False(gobCredential.HasPassword);
        Assert.Equal(credential.SessionId, gobCredential.SessionId);
        Assert.Equal(1000L, gobCredential.GetActiveDirectory()!.UserID);
        Assert.Equal(5, gobCredential.Attributes["list"][2].GetInt32());
        Assert.Equal(8, gobCredential.Attributes["nested"].GetProperty("List")[1].GetInt32());
    }

    [Fact]
    public static async Task ParsesRealmDefaultsAndPasswordEndpointFallbackAsync()
    {
        const string configurationText = """
            [libdefaults]
            default_realm = EXAMPLE.TEST
            renew_lifetime = 1d 2h
            default_tgs_enctypes = aes256-sha2 aes128-sha1 des-cbc-md5
            [realms]
            EXAMPLE.TEST = {
                kdc = localhost*
                kdc = ignored.example.test
                admin_server = localhost:750
            }
            [domain_realm]
            .example.test = EXAMPLE.TEST
            a.example.test = A.EXAMPLE.TEST
            """;
        var parsedConfig = KerberosConfiguration.Parse(configurationText);
        Assert.Equal("A.EXAMPLE.TEST", parsedConfig.ResolveRealm("a.example.test."));
        Assert.Equal("EXAMPLE.TEST", parsedConfig.ResolveRealm("foo.sub.example.test"));
        Assert.Equal(TimeSpan.FromHours(26), parsedConfig.Defaults.RenewLifetime);
        Assert.Equal("Aes256CtsHmacSha384,Aes128CtsHmacSha1", string.Join(',', parsedConfig.Defaults.GetServiceTicketTypes()));
        Assert.Equal(new KerberosEndpoint("localhost", 88), (await parsedConfig.GetKdcEndpointsAsync(null, true)).Single());
        Assert.Equal(new KerberosEndpoint("localhost", 464), (await parsedConfig.GetPasswordEndpointsAsync("EXAMPLE.TEST", true)).Single());
        var adminOnly = new KerberosConfiguration { Realms = [new KerberosRealmConfiguration("EXAMPLE.TEST") { AdminServers = ["admin.example:749"] }] };
        Assert.Equal(new KerberosEndpoint("admin.example", 464), (await adminOnly.GetPasswordEndpointsAsync("EXAMPLE.TEST", true)).Single());
        var legacyConfig = configurationText.Replace("admin_server = localhost:750", "admin_server = localhost:750\n        v4_instance_convert = {\n            foo = bar\n        }");
        var parsedLegacy = KerberosConfiguration.Parse(legacyConfig, out var configWarning);
        Assert.Equal(KerberosConfigurationError.UnsupportedDirective, configWarning!.Kind);
        Assert.Equal(new KerberosEndpoint("localhost", 88), (await parsedLegacy.GetKdcEndpointsAsync(null, true)).Single());
        var invalid = Assert.ThrowsAny<KerberosConfigurationException>(
            () => KerberosConfiguration.Parse("[libdefaults]\nnoaddresses = broken"));
        Assert.Equal(KerberosConfigurationError.Invalid, invalid.Kind);
    }

    [Fact]
    public static void ReadsHostAddressRepresentations()
    {
        Assert.Equal(IPAddress.IPv6Loopback, HostAddress.FromIpAddress(IPAddress.IPv6Loopback).ToIpAddress());
        Assert.Equal("abc", new HostAddress(0, [4, 3, 97, 98, 99]).GetAddress());
    }

    [Fact]
    public static void VerifiesSpnegoAndKerberosMechanismTokens()
    {
        var bytes = Hex("gss-ap-req");
        var negotiate = new SpnegoInitialToken([Spnego.KerberosOid], bytes);
        var (decoded, response) = Spnego.Decode(negotiate.Encode());
        if (decoded?.MechanismToken is null || response is not null)
            throw new InvalidOperationException("Failed to decode the SPNEGO initial token.");
        Assert.Equal(Spnego.KerberosOid, decoded.Mechanisms[0]);
        Bytes(bytes, decoded.MechanismToken);
        var complete = new SpnegoResponseToken(SpnegoState.AcceptCompleted, Spnego.KerberosOid);
        Bytes(Convert.FromHexString("A1143012A0030A0100A10B06092A864886F712010202"), complete.Encode());
        Assert.Equal(complete, Spnego.Decode(complete.Encode()).Response!);
        Assert.Equal(GssStatus.ContinueNeeded, complete.Verify().Status);
        Assert.Equal(GssStatus.ContinueNeeded, new SpnegoInitialToken([Spnego.KerberosOid], null).Verify().Status);
        Assert.Equal(GssStatus.BadMechanism, new SpnegoInitialToken([Spnego.IakerbOid], null).Verify().Status);
        Assert.Equal(GssStatus.DefectiveToken, new SpnegoInitialToken([Spnego.KerberosOid], [0x60]).Verify().Status);
        var initialContext = SpnegoToken.Decode(negotiate.Encode());
        Bytes(negotiate.Encode(), initialContext.Encode());
        Bytes(negotiate.Encode(false), Spnego.DecodeNegotiationToken(negotiate.Encode(false)).Initial!.Encode(false));
        Assert.Equal(GssStatus.NoCredentials, initialContext.Verify().Status);
        Assert.Equal(GssStatus.Failure, KerberosMechanismToken.Decode(new KerberosMechanismToken(ApplicationReply.Decode(Hex("ap-rep"))).Encode()).Verify().Status);
        var errorToken = new KerberosMechanismToken(KerberosErrorMessage.Decode(Hex("krb-error")));
        var errorContext = KerberosMechanismToken.Decode(errorToken.Encode()).Verify();
        Assert.Equal(GssStatus.Unavailable, errorContext.Status);
        Assert.Equal(errorToken.Error!.Code, errorContext.ProtocolError!.Code);
        Assert.False(errorContext.IsAuthenticated);
        Assert.Equal("defective token detected: malformed", new GssContextResult(GssStatus.DefectiveToken, "malformed").ToString());
    }

    [Fact]
    public static void RoundTripsGssMechanismNamesAndEncodesAuthenticatorChecksum()
    {
        foreach (var mechanism in Enum.GetValues<GssMechanismName>())
            Assert.Equal(mechanism, GssMechanismIdentifiers.FromOid(mechanism.ToOid())!.Value);
        Bytes(Convert.FromHexString("100000000000000000000000000000000000000030000000"),
            Spnego.AuthenticatorChecksum(GssContextFlags.Integrity | GssContextFlags.Confidentiality).Value);
    }

    [Fact]
    public static void ReencodesPacKeytabWithFullKeyVersion()
    {
        var keytab = Keytab.Decode(Hex("pac-keytab"));
        var (_, keyVersion) = keytab.GetEncryptionKey(PrincipalName.Parse("sysHTTP").Name, "TEST.GOKRB5", 2,
            EncryptionType.Aes256CtsHmacSha1);
        Assert.Equal(2u, keyVersion);
        byte[] reencodedKeytab = [.. Hex("pac-keytab"), 0, 0, 0, 2];
        reencodedKeytab[5] += 4;
        Bytes(reencodedKeytab, keytab.Encode());
    }

    [Fact]
    public static void DecodesPacDelegationDeviceAndCompressedClaims()
    {
        var compressedClaims = KerberosPac.DecodeClaims(Hex("pac-claims-hpack"));
        var delegation = KerberosPac.DecodeDelegationInfo(Hex("pac-delegation"));
        Assert.Equal("HTTP/app.example", delegation.ProxyTarget);
        Assert.Equal("HTTP/a.example@SMB.TEST,HOST/b.example@SMB.TEST", string.Join(',', delegation.Services));
        var device = KerberosPac.DecodeDeviceInfo(Hex("pac-device"));
        Assert.Equal(1000u, device.UserId);
        Assert.Equal(513u, device.PrimaryGroupId);
        Assert.Equal("S-1-5-21-1-2-3", device.AccountDomainSid);
        Assert.Equal("513,515", string.Join(',', device.AccountGroups.Select(group => group.RelativeId)));
        Assert.Equal(new PacExtraSid("S-1-5-32-545", 7), device.ExtraSids.Single());
        Assert.Equal("S-1-5-21-4-5-6", device.DomainGroups.Single().DomainSid);
        Assert.Equal("543,544", string.Join(',', device.DomainGroups.Single().Groups.Select(group => group.RelativeId)));
        Assert.Equal(PacClaimsCompression.XpressHuffman, compressedClaims.Compression);
        var uncompressedClaim = KerberosPac.DecodeClaims(Hex("pac-claims-string")).Sources[0].Claims[0];
        Assert.Equal(uncompressedClaim.Id, compressedClaims.Sources[0].Claims[0].Id);
        Assert.Equal(uncompressedClaim.Values[0], compressedClaims.Sources[0].Claims[0].Values[0]);
    }

    [Fact]
    public static void MatchesPinnedKerberosEncryptionProfiles()
    {
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "profiles.txt")))
        {
            var fields = line.Split(' ');
            var type = (EncryptionType)int.Parse(fields[0], CultureInfo.InvariantCulture);
            var expectedKey = Convert.FromHexString(fields[1]);
            var payload = Convert.FromHexString(fields[2]);
            var cipher = Convert.FromHexString(fields[3]);
            var expectedChecksum = Convert.FromHexString(fields[4]);
            var expectedIv = fields[5] == "-" ? [] : Convert.FromHexString(fields[5]);
            var key = KerberosCryptography.StringToKey(type, "pássword-value", "TEST.GOKRB5testuser");
            var profile = KerberosCryptography.GetProfile(type);
            Bytes(expectedKey, key.Value);
            Bytes(expectedKey, profile.StringToKey("pássword-value", "TEST.GOKRB5testuser", profile.DefaultParameters));
            Bytes(expectedChecksum, KerberosCryptography.Checksum(payload, key, 11).Value);
            var checksum = new KerberosChecksum(profile.ChecksumType, expectedChecksum);
            Assert.True(KerberosCryptography.VerifyChecksum(payload, key, 11, checksum));
            Assert.True(KerberosCryptography.VerifyChecksum(profile, payload, key, 11, checksum));
            var padded = type == EncryptionType.Des3CbcSha1 ? new byte[(payload.Length + 7) / 8 * 8] : payload;
            payload.CopyTo(padded, 0);
            Bytes(padded, KerberosCryptography.Decrypt(cipher, key, 11));
            var confounder = Enumerable.Repeat((byte)0xA5, profile.ConfounderSize).ToArray();
            var (nextIv, encrypted) = KerberosCryptography.EncryptMessage(profile, payload, key.Value, 11, confounder);
            Bytes(expectedIv, nextIv);
            Bytes(cipher, encrypted);
            var (randomIv, envelope) = KerberosCryptography.EncryptWithNextIv(payload, key, 11, keyVersion: 7);
            Assert.Equal(7u, envelope.KeyVersion);
            Bytes(padded, KerberosCryptography.Decrypt(profile, envelope, key, 11));
            Bytes(padded, KerberosCryptography.Decrypt(KerberosCryptography.Encrypt(payload, key, 11), key, 11));
            var ivOffset = expectedIv.Length == 0 ? 0 : cipher.AsSpan().IndexOf(expectedIv);
            Bytes(envelope.Cipher.AsSpan(ivOffset, expectedIv.Length), randomIv);
            byte[] plaintext = [.. confounder, .. padded];
            Assert.True(profile.VerifyIntegrity(key.Value, cipher, plaintext, 11));
            Assert.False(profile.VerifyIntegrity(key.Value, cipher, plaintext, 12));
            Assert.False(profile.VerifyIntegrity(key.Value, cipher.AsSpan(0, 1), plaintext, 11));
            cipher[type == EncryptionType.Rc4Hmac ? 0 : cipher.Length - 1] ^= 1;
            Assert.False(profile.VerifyIntegrity(key.Value, cipher, plaintext, 11));
            Fails(KerberosErrorCode.BadIntegrity, () => KerberosCryptography.Decrypt(cipher, key, 11));
        }
    }

    [Fact]
    public static void MatchesPinnedEncryptionProfileOperations()
    {
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "profile-operations.txt")))
        {
            var fields = line.Split(' ');
            var type = (EncryptionType)int.Parse(fields[0], CultureInfo.InvariantCulture);
            var key = Convert.FromHexString(fields[1]);
            var label = Convert.FromHexString(fields[2]);
            var payload = Convert.FromHexString(fields[3]);
            var expectedIv = Convert.FromHexString(fields[4]);
            var expectedCiphertext = Convert.FromHexString(fields[5]);
            var expectedRandom = Convert.FromHexString(fields[6]);
            var expectedDerived = Convert.FromHexString(fields[7]);
            var (iv, ciphertext) = KerberosCryptography.EncryptData(type, key, payload);
            Bytes(expectedIv, iv);
            Bytes(expectedCiphertext, ciphertext);
            var padded = type == EncryptionType.Des3CbcSha1 ? KerberosCryptography.ZeroPad(payload, 8) : payload;
            Bytes(padded, KerberosCryptography.DecryptData(type, key, ciphertext));
            Bytes(expectedRandom, KerberosCryptography.DeriveRandom(type, key, label));
            Bytes(expectedDerived, KerberosCryptography.DeriveKey(type, key, label));
        }
    }

    [Fact]
    public static void MatchesPinnedRc4UnicodeBehavior()
    {
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "rc4-unicode.txt")))
        {
            var pair = line.Split(' ');
            var password = Encoding.UTF8.GetString(Convert.FromHexString(pair[0]));
            if (pair[1] == "error")
                Assert.ThrowsAny<ArgumentException>(() =>
                    KerberosCryptography.StringToKey(EncryptionType.Rc4Hmac, password, string.Empty));
            else
                Bytes(Convert.FromHexString(pair[1]),
                    KerberosCryptography.StringToKey(EncryptionType.Rc4Hmac, password, string.Empty).Value);
        }
    }

    [Fact]
    public static void RejectsInvalidServiceTokens()
    {
        var serviceKeytab = Keytab.Decode(Hex("service-keytab"));
        var service = new KerberosService(serviceKeytab);
        Fails(KerberosErrorCode.MessageType, () => service.Accept(new byte[] { 0xFF }));
        Fails(KerberosErrorCode.NoKey, () => service.Accept(Hex("gss-ap-req")));
    }

    [Fact]
    public static void ReplayCacheAcceptsAnAuthenticatorOnlyOnce()
    {
        var replay = new KerberosReplayCache();
        var application = PrincipalName.Parse("HTTP/service.fixture").Name;
        var unique = KerberosAuthenticator.Decode(KerberosAuthenticator.Create("SMB.TEST", PrincipalName.Parse("replay-fixture").Name).Encode());
        var acceptedCount = 0;
        Parallel.For(0, 64, _ =>
        {
            if (!replay.IsReplay(application, unique))
                Interlocked.Increment(ref acceptedCount);
        });
        Assert.Equal(1, acceptedCount);
        replay.ClearOldEntries(TimeSpan.FromTicks(-1));
        Assert.False(replay.IsReplay(application, unique));
    }
}
