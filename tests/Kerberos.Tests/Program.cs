using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

static byte[] Fixture(string name) => Convert.FromHexString(File.ReadAllText(
    Path.Combine(AppContext.BaseDirectory, "Reference", name + ".hex")).Trim());

static void Equal<T>(T expected, T actual) where T : notnull
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
        throw new InvalidOperationException($"Expected {expected}, received {actual}.");
}

static void Bytes(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual) => Equal(Convert.ToHexString(expected), Convert.ToHexString(actual));

static void Fails(KerberosErrorCode expected, Action test)
{
    try { test(); }
    catch (KerberosException exception) when (exception.Code == expected) { return; }
    throw new InvalidOperationException($"Expected Kerberos error {expected}.");
}

byte[] bytes = Fixture("authenticator");
KerberosAuthenticator authenticator = KerberosAuthenticator.Decode(bytes);
Equal("hftsai/extra", authenticator.Client.ToString());
Equal("ATHENA.MIT.EDU", authenticator.Realm);
Bytes(bytes, authenticator.Encode());
AuthenticatorGenerationTests.Run();
AuthorizationDataTests.Run();
Asn1MessageFixtureTests.Run(Fixture);
KerberosAsnLengthTests.Run();

bytes = Fixture("ticket");
Ticket ticketFixture = Ticket.Decode(bytes);
Bytes(bytes, ticketFixture.Encode());
TicketSequenceTests.Run(ticketFixture);
TicketValidityTests.Run(ticketFixture);
KerberosServiceTests.RunDecisions(ticketFixture, authenticator);
bytes = Fixture("ap-req");
Bytes(bytes, ApplicationRequest.Decode(bytes).Encode());
bytes = Fixture("ap-rep");
Bytes(bytes, ApplicationReply.Decode(bytes).Encode());
bytes = Fixture("ap-reply-part");
Bytes(bytes, ApplicationReplyPart.Decode(bytes).Encode());
foreach (string name in new[] { "as-request", "tgs-request" })
{
    bytes = Fixture(name);
    Bytes(bytes, KdcRequest.Decode(bytes).Encode());
}
foreach (string name in new[] { "as-reply", "tgs-reply" })
{
    bytes = Fixture(name);
    Bytes(bytes, KdcReply.Decode(bytes).Encode());
}
KdcReplyPartTests.Run(Fixture("encrypted-reply-part"));
TgsReplyVerificationTests.Run();
await KdcPreauthenticationTests.RunAsync();
PreauthenticationTimestampTests.Run();
AsRequestFactoryTests.Run();
RequestLifetimeTests.Run();
KerberosFlagTests.Run();
bytes = Fixture("krb-error");
Bytes(bytes, KerberosErrorMessage.Decode(bytes).Encode());
KerberosErrorMessageTests.Run();
bytes = Fixture("krb-safe");
Bytes(bytes, KerberosSafeMessage.Decode(bytes).Encode());
bytes = Fixture("krb-priv");
Bytes(bytes, KerberosPrivateMessage.Decode(bytes).Encode());
bytes = Fixture("krb-priv-part");
Bytes(bytes, ProtectedMessageBody.DecodePrivate(bytes).EncodePrivate());
MessageCodecTests.Run();
KerberosCredentialPartMetadataTests.Run();
bytes = Fixture("typed-data");
Bytes(bytes, KerberosTypedData.EncodeSequence(KerberosTypedData.DecodeSequence(bytes)));
Bytes(Fixture("kpasswd-change-data"), new PasswordChangeData("newpassword"u8.ToArray(),
    new(PrincipalNameType.Principal, "testuser1"), "TEST.GOKRB5").Encode());
bytes = Fixture("kpasswd-request");
PasswordChangeRequestTests.Run(bytes);
PasswordChangeReplyTests.Run(Fixture("kpasswd-reply"));
foreach (string name in new[] { "enc-data-signed-kvno", "enc-data-large-kvno" })
{
    bytes = Fixture(name);
    Bytes(bytes, EncryptedData.Decode(bytes).Encode());
}
KerberosOperationErrorTests.Run();
KerberosIanaTests.Run();

var cache = CredentialCache.Decode(Fixture("ccache"));
await KerberosServiceTests.RunAuthenticatorFixtureAsync(cache);
await KdcRenewalTests.RunAsync(cache);
await TgsReferralTests.RunAsync(cache);
CredentialCacheIdentityTests.Run();
CredentialFileCacheTests.Run(cache, Fixture("credential-zero-gob"));
KeytabFormatTests.Run(Fixture("keytab-upstream-user"), Fixture("keytab-ktutil-user"), Fixture("keytab-ktutil-service"));
CredentialFileReuseTests.Run(Fixture("keytab-upstream-user"), Fixture("ccache"));
using (var cachedClient = KerberosClient.FromCredentialCache(cache, new()))
    Equal("testuser1", cachedClient.Principal.ToString());
byte[]? reencodedVersionOne = null;
foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "legacy-formats.txt")))
{
    string[] pair = line.Split(' ', 2);
    bool keytabVersionOne = pair[0].StartsWith("keytab-v1", StringComparison.Ordinal);
    if (!BitConverter.IsLittleEndian && (keytabVersionOne || pair[0] is "ccache-v1" or "ccache-v2"))
        continue;
    byte[] encoding = Convert.FromHexString(pair[1]);
    if (pair[0] == "keytab-v1-go-reencoded")
    {
        Bytes(encoding, reencodedVersionOne!);
        try
        {
            Keytab.Decode(encoding);
            throw new InvalidOperationException("The Go version 1 re-encoding unexpectedly decoded.");
        }
        catch (FormatException)
        {
        }
        continue;
    }
    if (keytabVersionOne)
    {
        Keytab legacy = Keytab.Decode(encoding);
        Equal((byte)1, legacy.Version);
        Equal("cifs/fixture.example", legacy.Entries[0].Principal.ToString());
        Equal(257u, legacy.Entries[0].KeyVersion);
        reencodedVersionOne = legacy.Encode();
    }
    else
    {
        CredentialCache legacy = CredentialCache.Decode(encoding);
        Equal((byte)(pair[0][^1] - '0'), legacy.Version);
        Equal("user", legacy.DefaultPrincipal.Principal.ToString());
        Equal("SMB.TEST", legacy.DefaultPrincipal.Realm);
        Equal("cifs/fixture.example", legacy.Entries[0].Service.Principal.ToString());
        Equal(EncryptionType.Aes128CtsHmacSha1, legacy.Entries[0].SessionKey.Type);
    }
}

KerberosCredentials credential = KerberosCredentials.DecodeGoGob(Fixture("credentials-gob"));
Equal("alice", credential.Username);
Equal("Alice Fixture", credential.DisplayName);
Equal("SMB.TEST", credential.Realm);
Equal("alice", credential.Principal.ToString());
Equal(new DateTimeOffset(2025, 3, 7, 12, 30, 50, TimeSpan.Zero), credential.AuthTime);
Equal(true, credential.Authenticated);
Equal(true, credential.IsAuthorized("enabled"));
Equal(false, credential.IsAuthorized("disabled"));
Equal(42, credential.Attributes["number"].GetInt32());
Equal("test", credential.Attributes["ou"].GetString()!);
Equal(1000L, credential.GetActiveDirectory()!.UserID);
Equal("S-1-5-21-1-2-3-513", credential.GetActiveDirectory()!.GroupMembershipSIDs[0]);
credential.WithPassword("fixture-secret");
Equal(false, credential.ToJson().Contains("fixture-secret", StringComparison.Ordinal));
KerberosCredentials jsonCredential = KerberosCredentials.Decode(credential.Encode());
Equal(false, jsonCredential.HasPassword);
Equal(credential.SessionId, jsonCredential.SessionId);
Equal(true, jsonCredential.IsAuthorized("enabled"));
credential.SetAttribute("list", new[] { 3, 4, 5 });
credential.SetAttribute("nested", new { Name = "nested", List = new[] { 7, 8 } });
byte[] encodedCredentials = credential.EncodeGoGob();
if (Environment.GetEnvironmentVariable("KERBEROS_TEST_WRITE_GOB") is { } gobFile)
    File.WriteAllText(gobFile, Convert.ToHexString(encodedCredentials));
KerberosCredentials gobCredential = KerberosCredentials.DecodeGoGob(encodedCredentials);
Equal(false, gobCredential.HasPassword);
Equal(credential.SessionId, gobCredential.SessionId);
Equal(1000L, gobCredential.GetActiveDirectory()!.UserID);
Equal(5, gobCredential.Attributes["list"][2].GetInt32());
Equal(8, gobCredential.Attributes["nested"].GetProperty("List")[1].GetInt32());
CredentialGobMetadataTests.Run(Fixture("credential-metadata-gob"));
CredentialSessionIdTests.Run();
CredentialJsonTests.Run();
CredentialTimeTests.Run();
CredentialIdentityTests.Run();
ConfigurationInputTests.Run();
await ConfigurationJsonTests.RunAsync();
await ConfigurationEnctypeTests.RunAsync();
await ConfigurationEndpointOrderTests.RunAsync();
await ConfigurationEditTests.RunAsync();
await UpstreamConfigurationTests.RunAsync();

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
Equal("A.EXAMPLE.TEST", parsedConfig.ResolveRealm("a.example.test."));
Equal("EXAMPLE.TEST", parsedConfig.ResolveRealm("foo.sub.example.test"));
Equal(TimeSpan.FromHours(26), parsedConfig.Defaults.RenewLifetime);
Equal("Aes256CtsHmacSha384,Aes128CtsHmacSha1", string.Join(',', parsedConfig.Defaults.GetServiceTicketTypes()));
Equal(new KerberosEndpoint("localhost", 88), (await parsedConfig.GetKdcEndpointsAsync(null, true)).Single());
Equal(new KerberosEndpoint("localhost", 464), (await parsedConfig.GetPasswordEndpointsAsync("EXAMPLE.TEST", true)).Single());
var adminOnly = new KerberosConfiguration { Realms = [new("EXAMPLE.TEST") { AdminServers = ["admin.example:749"] }] };
Equal(new KerberosEndpoint("admin.example", 464), (await adminOnly.GetPasswordEndpointsAsync("EXAMPLE.TEST", true)).Single());
string legacyConfig = configurationText.Replace("admin_server = localhost:750", "admin_server = localhost:750\n        v4_instance_convert = {\n            foo = bar\n        }");
var parsedLegacy = KerberosConfiguration.Parse(legacyConfig, out var configWarning);
Equal(KerberosConfigurationError.UnsupportedDirective, configWarning!.Kind);
Equal(new KerberosEndpoint("localhost", 88), (await parsedLegacy.GetKdcEndpointsAsync(null, true)).Single());
try
{
    KerberosConfiguration.Parse("[libdefaults]\nnoaddresses = broken");
    throw new InvalidOperationException("An invalid Kerberos configuration was accepted.");
}
catch (KerberosConfigurationException exception) when (exception.Kind == KerberosConfigurationError.Invalid)
{
}
byte[] largeApplicationValue = KerberosAsn.AddApplicationTag(new byte[130], 31);
Equal((130, 2), KerberosAsn.ReadLength(largeApplicationValue));
Equal(2, KerberosAsn.GetLengthHeaderSize(KerberosAsn.AddApplicationTag(new byte[130], 1)));
Equal(IPAddress.IPv6Loopback, HostAddress.FromIpAddress(IPAddress.IPv6Loopback).ToIpAddress());
Equal("abc", new HostAddress(0, [4, 3, 97, 98, 99]).GetAddress());
HostAddressTests.Run();
UpstreamProtocolTypeTests.Run(Fixture);

GssMessageTokenTests.Run();

bytes = Fixture("gss-ap-req");
SpnegoInitialToken negotiate = new([Spnego.KerberosOid], bytes);
var (decoded, response) = Spnego.Decode(negotiate.Encode());
if (decoded?.MechanismToken is null || response is not null)
    throw new InvalidOperationException("Failed to decode the SPNEGO initial token.");
Equal(Spnego.KerberosOid, decoded.Mechanisms[0]);
Bytes(bytes, decoded.MechanismToken);
var complete = new SpnegoResponseToken(SpnegoState.AcceptCompleted, Spnego.KerberosOid);
Bytes(Convert.FromHexString("A1143012A0030A0100A10B06092A864886F712010202"), complete.Encode());
Equal(complete, Spnego.Decode(complete.Encode()).Response!);
Equal(GssStatus.ContinueNeeded, complete.Verify().Status);
Equal(GssStatus.ContinueNeeded, new SpnegoInitialToken([Spnego.KerberosOid], null).Verify().Status);
Equal(GssStatus.BadMechanism, new SpnegoInitialToken([Spnego.IakerbOid], null).Verify().Status);
Equal(GssStatus.DefectiveToken, new SpnegoInitialToken([Spnego.KerberosOid], [0x60]).Verify().Status);
var initialContext = SpnegoToken.Decode(negotiate.Encode());
Bytes(negotiate.Encode(), initialContext.Encode());
Bytes(negotiate.Encode(false), Spnego.DecodeNegotiationToken(negotiate.Encode(false)).Initial!.Encode(false));
Equal(GssStatus.NoCredentials, initialContext.Verify().Status);
Equal(GssStatus.Failure, KerberosMechanismToken.Decode(new KerberosMechanismToken(ApplicationReply.Decode(Fixture("ap-rep"))).Encode()).Verify().Status);
var errorToken = new KerberosMechanismToken(KerberosErrorMessage.Decode(Fixture("krb-error")));
GssContextResult errorContext = KerberosMechanismToken.Decode(errorToken.Encode()).Verify();
Equal(GssStatus.Unavailable, errorContext.Status);
Equal(errorToken.Error!.Code, errorContext.ProtocolError!.Code);
Equal(false, errorContext.IsAuthenticated);
Equal("defective token detected: malformed", new GssContextResult(GssStatus.DefectiveToken, "malformed").ToString());
GssHelperTests.Run();
SpnegoNegotiationTests.Run(Fixture);
foreach (GssMechanismName mechanism in Enum.GetValues<GssMechanismName>())
    Equal(mechanism, GssMechanismIdentifiers.FromOid(mechanism.ToOid())!.Value);
Bytes(Convert.FromHexString("100000000000000000000000000000000000000030000000"),
    Spnego.AuthenticatorChecksum(GssContextFlags.Integrity | GssContextFlags.Confidentiality).Value);

KeytabJsonTests.Run();
KeytabSelectionTests.Run();
Keytab keytab = Keytab.Decode(Fixture("pac-keytab"));
var (serviceKey, keyVersion) = keytab.GetEncryptionKey(PrincipalName.Parse("sysHTTP").Name, "TEST.GOKRB5", 2,
    EncryptionType.Aes256CtsHmacSha1);
Equal(2u, keyVersion);
byte[] reencodedKeytab = [.. Fixture("pac-keytab"), 0, 0, 0, 2];
reencodedKeytab[5] += 4;
Bytes(reencodedKeytab, keytab.Encode());
PacReferenceTests.Run(Fixture, serviceKey);
var compressedClaims = KerberosPac.DecodeClaims(Fixture("pac-claims-hpack"));
PacDelegationInfo delegation = KerberosPac.DecodeDelegationInfo(Fixture("pac-delegation"));
Equal("HTTP/app.example", delegation.ProxyTarget);
Equal("HTTP/a.example@SMB.TEST,HOST/b.example@SMB.TEST", string.Join(',', delegation.Services));
PacDeviceInfo device = KerberosPac.DecodeDeviceInfo(Fixture("pac-device"));
Equal(1000u, device.UserId);
Equal(513u, device.PrimaryGroupId);
Equal("S-1-5-21-1-2-3", device.AccountDomainSid);
Equal("513,515", string.Join(',', device.AccountGroups.Select(group => group.RelativeId)));
Equal(new PacExtraSid("S-1-5-32-545", 7), device.ExtraSids.Single());
Equal("S-1-5-21-4-5-6", device.DomainGroups.Single().DomainSid);
Equal("543,544", string.Join(',', device.DomainGroups.Single().Groups.Select(group => group.RelativeId)));
Equal(PacClaimsCompression.XpressHuffman, compressedClaims.Compression);
var uncompressedClaim = KerberosPac.DecodeClaims(Fixture("pac-claims-string")).Sources[0].Claims[0];
Equal(uncompressedClaim.Id, compressedClaims.Sources[0].Claims[0].Id);
Equal(uncompressedClaim.Values[0], compressedClaims.Sources[0].Claims[0].Values[0]);

PinnedCryptoTests.Run();
foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "profiles.txt")))
{
    string[] fields = line.Split(' ');
    EncryptionType type = (EncryptionType)int.Parse(fields[0], CultureInfo.InvariantCulture);
    byte[] expectedKey = Convert.FromHexString(fields[1]);
    byte[] payload = Convert.FromHexString(fields[2]);
    byte[] cipher = Convert.FromHexString(fields[3]);
    byte[] expectedChecksum = Convert.FromHexString(fields[4]);
    byte[] expectedIv = fields[5] == "-" ? [] : Convert.FromHexString(fields[5]);
    EncryptionKey key = KerberosCryptography.StringToKey(type, "pássword-value", "TEST.GOKRB5testuser");
    EncryptionProfile profile = KerberosCryptography.GetProfile(type);
    Bytes(expectedKey, key.Value);
    Bytes(expectedKey, profile.StringToKey("pássword-value", "TEST.GOKRB5testuser", profile.DefaultParameters));
    Bytes(expectedChecksum, KerberosCryptography.Checksum(payload, key, 11).Value);
    var checksum = new KerberosChecksum(profile.ChecksumType, expectedChecksum);
    Equal(true, KerberosCryptography.VerifyChecksum(payload, key, 11, checksum));
    Equal(true, KerberosCryptography.VerifyChecksum(profile, payload, key, 11, checksum));
    byte[] padded = type == EncryptionType.Des3CbcSha1 ? new byte[(payload.Length + 7) / 8 * 8] : payload;
    payload.CopyTo(padded, 0);
    Bytes(padded, KerberosCryptography.Decrypt(cipher, key, 11));
    byte[] confounder = Enumerable.Repeat((byte)0xA5, profile.ConfounderSize).ToArray();
    var (nextIv, encrypted) = KerberosCryptography.EncryptMessage(profile, payload, key.Value, 11, confounder);
    Bytes(expectedIv, nextIv);
    Bytes(cipher, encrypted);
    var (randomIv, envelope) = KerberosCryptography.EncryptWithNextIv(payload, key, 11, keyVersion: 7);
    Equal(7u, envelope.KeyVersion);
    Bytes(padded, KerberosCryptography.Decrypt(profile, envelope, key, 11));
    Bytes(padded, KerberosCryptography.Decrypt(KerberosCryptography.Encrypt(payload, key, 11), key, 11));
    int ivOffset = expectedIv.Length == 0 ? 0 : cipher.AsSpan().IndexOf(expectedIv);
    Bytes(envelope.Cipher.AsSpan(ivOffset, expectedIv.Length), randomIv);
    byte[] plaintext = [.. confounder, .. padded];
    Equal(true, profile.VerifyIntegrity(key.Value, cipher, plaintext, 11));
    Equal(false, profile.VerifyIntegrity(key.Value, cipher, plaintext, 12));
    Equal(false, profile.VerifyIntegrity(key.Value, cipher.AsSpan(0, 1), plaintext, 11));
    cipher[type == EncryptionType.Rc4Hmac ? 0 : cipher.Length - 1] ^= 1;
    Equal(false, profile.VerifyIntegrity(key.Value, cipher, plaintext, 11));
    Fails(KerberosErrorCode.BadIntegrity, () => KerberosCryptography.Decrypt(cipher, key, 11));
}

foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "profile-operations.txt")))
{
    string[] fields = line.Split(' ');
    EncryptionType type = (EncryptionType)int.Parse(fields[0], CultureInfo.InvariantCulture);
    byte[] key = Convert.FromHexString(fields[1]);
    byte[] label = Convert.FromHexString(fields[2]);
    byte[] payload = Convert.FromHexString(fields[3]);
    byte[] expectedIv = Convert.FromHexString(fields[4]);
    byte[] expectedCiphertext = Convert.FromHexString(fields[5]);
    byte[] expectedRandom = Convert.FromHexString(fields[6]);
    byte[] expectedDerived = Convert.FromHexString(fields[7]);
    var (iv, ciphertext) = KerberosCryptography.EncryptData(type, key, payload);
    Bytes(expectedIv, iv);
    Bytes(expectedCiphertext, ciphertext);
    byte[] padded = type == EncryptionType.Des3CbcSha1 ? KerberosCryptography.ZeroPad(payload, 8) : payload;
    Bytes(padded, KerberosCryptography.DecryptData(type, key, ciphertext));
    Bytes(expectedRandom, KerberosCryptography.DeriveRandom(type, key, label));
    Bytes(expectedDerived, KerberosCryptography.DeriveKey(type, key, label));
}

foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "rc4-unicode.txt")))
{
    string[] pair = line.Split(' ');
    string password = Encoding.UTF8.GetString(Convert.FromHexString(pair[0]));
    if (pair[1] == "error")
    {
        try
        {
            KerberosCryptography.StringToKey(EncryptionType.Rc4Hmac, password, string.Empty);
            throw new InvalidOperationException("Unexpected RC4 supplementary-character support.");
        }
        catch (ArgumentException)
        {
        }
    }
    else
        Bytes(Convert.FromHexString(pair[1]), KerberosCryptography.StringToKey(EncryptionType.Rc4Hmac, password, string.Empty).Value);
}

Keytab serviceKeytab = Keytab.Decode(Fixture("service-keytab"));
KerberosServiceTests.RunBadMatch(serviceKeytab, Fixture("service-badmatch-ap-req"));
var service = new KerberosService(serviceKeytab);
Fails(KerberosErrorCode.MessageType, () => service.Accept(new byte[] { 0xFF }));
Fails(KerberosErrorCode.NoKey, () => service.Accept(Fixture("gss-ap-req")));
var replay = new KerberosReplayCache();
var application = PrincipalName.Parse("HTTP/service.fixture").Name;
var unique = KerberosAuthenticator.Decode(KerberosAuthenticator.Create("SMB.TEST", PrincipalName.Parse("replay-fixture").Name).Encode());
int acceptedCount = 0;
Parallel.For(0, 64, _ =>
{
    if (!replay.IsReplay(application, unique))
        Interlocked.Increment(ref acceptedCount);
});
Equal(1, acceptedCount);
replay.ClearOldEntries(TimeSpan.FromTicks(-1));
Equal(false, replay.IsReplay(application, unique));
await ClientLifecycleTests.CancellationAsync();
await ServiceCacheMetadataTests.RunAsync();
await ClientDiagnosticsTests.RunAsync();
await ClientConfigurationTests.RunAsync();
await KdcTransportTests.RunAsync();
await PasswordChangeRejectionTests.RunAsync();
await DnsDiscoveryTests.RunAsync();
await KerberosHttpTests.RunAsync(cache);

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_NATIVE_FILES") is { } nativeFixtures)
{
    CredentialFileCacheTests.RunNative(nativeFixtures);
    KeytabFormatTests.RunNative(nativeFixtures);
}

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_KDC") is { } endpoint)
{
    static string Setting(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Missing integration setting {name}.");

    string realm = Setting("KERBEROS_TEST_REALM");
    string username = Setting("KERBEROS_TEST_USERNAME");
    string password = Setting("KERBEROS_TEST_PASSWORD");
    string spn = Setting("KERBEROS_TEST_SERVICE");
    string? passwordEndpoint = Environment.GetEnvironmentVariable("KERBEROS_TEST_KPASSWD");
    bool udp = Environment.GetEnvironmentVariable("KERBEROS_TEST_UDP") == "1";
    var configuration = KerberosConfiguration.Parse($$"""
        [libdefaults]
        default_realm = {{realm}}
        udp_preference_limit = {{(udp ? 32700 : 1)}}
        [realms]
        {{realm}} = {
            kdc = {{endpoint}}
            kpasswd_server = {{passwordEndpoint ?? endpoint}}
        }
        """);
    using var client = KerberosClient.WithPassword(username, realm, password, configuration);
    bool expectPac = Environment.GetEnvironmentVariable("KERBEROS_TEST_EXPECT_PAC") == "1";
    Keytab acceptorKeytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
    var acceptor = new KerberosService(acceptorKeytab, new() { RequireValidPac = expectPac });
    if (Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_LOG_ORACLE") is { } clientLogOracle)
        await ClientLifecycleTests.CompareLiveLogsAsync(username, realm, password, spn, configuration, acceptor, clientLogOracle);
    if (Environment.GetEnvironmentVariable("KERBEROS_TEST_SERVICE_METADATA_ORACLE") is { } oracle)
        await KerberosServiceTests.RunNativeAsync(oracle, acceptorKeytab,
            Setting("KERBEROS_TEST_SERVICE_KEYTAB"), expectPac);
    await client.LoginAsync();
    var first = await client.CreateSpnegoTokenAsync(spn);
    KerberosAcceptance accepted = acceptor.Accept(first.Token);
    Equal(username, accepted.Username);
    Equal(realm, accepted.Realm);
    Bytes(first.SessionKey.Value, accepted.SessionKey);
    if (expectPac)
    {
        if (!accepted.Groups.Any(static sid => sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) &&
            sid.EndsWith("-513", StringComparison.Ordinal)))
            throw new InvalidOperationException("Expected the AD Domain Users SID in the verified PAC.");
        Console.WriteLine($"Verified PAC with {accepted.Groups.Count} group SIDs.");
    }
    if (Environment.GetEnvironmentVariable("KERBEROS_TEST_EXPECT_PARTIAL_PAC") == "1")
    {
        var partial = await client.CreateSpnegoTokenAsync(spn);
        Fails(KerberosErrorCode.BadIntegrity, () => new KerberosService(acceptorKeytab).Accept(partial.Token));
    }
    Fails(KerberosErrorCode.Repeat, () => acceptor.Accept(first.Token));
    Fails(KerberosErrorCode.Repeat, () => new KerberosService(acceptorKeytab).Accept(first.Token));
    var second = await client.CreateSpnegoTokenAsync(spn, useSubkey: true, wrapSpnego: false);
    Bytes(second.SessionKey.Value, acceptor.Accept(second.Token).SessionKey);
    if (Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_KEYTAB") is { } clientKeytab)
    {
        using var keytabClient = KerberosClient.WithKeytab(username, realm, Keytab.Load(clientKeytab), configuration);
        await keytabClient.LoginAsync();
        var context = await keytabClient.CreateSpnegoTokenAsync(spn);
        Bytes(context.SessionKey.Value, acceptor.Accept(context.Token).SessionKey);
    }
    if (Environment.GetEnvironmentVariable("KERBEROS_TEST_CCACHE") is { } cachePath)
    {
        using var cached = KerberosClient.FromCredentialCache(CredentialCache.Load(cachePath), configuration);
        await cached.LoginAsync();
        var context = await cached.CreateSpnegoTokenAsync(spn);
        Bytes(context.SessionKey.Value, acceptor.Accept(context.Token).SessionKey);
        await KerberosServiceTests.RunLiveAsync(cached, acceptorKeytab, spn, username, realm);
    }

    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    using var reservePort = new TcpListener(IPAddress.Loopback, 0);
    reservePort.Start();
    int port = ((IPEndPoint)reservePort.LocalEndpoint).Port;
    reservePort.Stop();
    Uri address = new($"http://127.0.0.1:{port}/");
    using HttpListener listener = new();
    listener.Prefixes.Add(address.AbsoluteUri);
    listener.Start();
    Task httpServer = Task.Run(async () =>
    {
        for (int i = 0; i < 2; i++)
        {
            HttpListenerContext request = await listener.GetContextAsync().WaitAsync(deadline.Token);
            using HttpListenerResponse response = request.Response;
            await KerberosHttp.AuthenticateAsync(request, acceptor, async (_, identity, token) =>
            {
                byte[] value = Encoding.UTF8.GetBytes(identity.Username);
                response.ContentLength64 = value.Length;
                await response.OutputStream.WriteAsync(value, token);
            }, cancellationToken: deadline.Token);
        }
    }, deadline.Token);
    using var http = new KerberosHttpClient(client, spn);
    using HttpResponseMessage authenticated = await http.GetAsync(address, deadline.Token);
    Equal(HttpStatusCode.OK, authenticated.StatusCode);
    Equal(username, await authenticated.Content.ReadAsStringAsync(deadline.Token));
    await httpServer;
    await KerberosServiceTests.RunLiveAsync(client, acceptorKeytab, spn, username, realm);
    await KerberosHttpTests.RunLiveAsync(client, acceptor, acceptorKeytab, spn, username);
    string basicHeader = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{username}:{password}"));
    var basic = new KerberosBasicAuthenticator(basicHeader, spn, configuration, acceptor);
    Equal("Kerberos Basic", basic.Mechanism);
    KerberosIdentity basicIdentity = await basic.AuthenticateAsync();
    Equal(username, basicIdentity.Username);
    Equal(realm, basicIdentity.Realm);
    Equal(true, basicIdentity.Credentials?.Authenticated == true);

    if (passwordEndpoint is not null)
    {
        string account = Setting("KERBEROS_TEST_KPASSWD_USERNAME");
        string original = Setting("KERBEROS_TEST_KPASSWD_PASSWORD");
        string replacement = Setting("KERBEROS_TEST_KPASSWD_REPLACEMENT");
        using var changing = KerberosClient.WithPassword(account, realm, original, configuration);
        Equal(PasswordChangeStatus.Success, (await changing.ChangePasswordAsync(replacement)).Status);
        try
        {
            using var verification = KerberosClient.WithPassword(account, realm, replacement, configuration);
            await verification.LoginAsync();
        }
        finally
        {
            Equal(PasswordChangeStatus.Success, (await changing.ChangePasswordAsync(original)).Status);
        }
        using var restored = KerberosClient.WithPassword(account, realm, original, configuration);
        await restored.LoginAsync();
        Console.WriteLine("Kerberos password change and restoration passed.");
    }
    if (Environment.GetEnvironmentVariable("KERBEROS_TEST_RENEW") == "1")
    {
        await ClientLifecycleTests.RenewAsync(username, realm, password, configuration);
        Console.WriteLine("Kerberos scheduled client renewal passed.");
    }
    if (Environment.GetEnvironmentVariable("KERBEROS_TEST_U2U") == "1")
    {
        Ticket verifyingTicket = await client.GetTicketGrantingTicketAsync();
        KerberosServiceTicket userTicket = await client.GetUserToUserTicketAsync(username, verifyingTicket);
        Equal(username, userTicket.Ticket.Service.ToString());
        Equal(realm, userTicket.Ticket.Realm);
        Console.WriteLine("Kerberos user-to-user ticket acquisition passed.");
    }
    Console.WriteLine("Kerberos live KDC checks passed.");
}

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_TRUSTED_KDC") is { } trustedKdc)
{
    static string Setting(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Missing trust integration setting {name}.");

    await ClientLifecycleTests.CrossRealmAsync(trustedKdc, Setting("KERBEROS_TEST_TRUSTED_RESOURCE_KDC"),
        Setting("KERBEROS_TEST_TRUSTED_CLIENT_KEYTAB"), Setting("KERBEROS_TEST_TRUSTED_SERVICE_KEYTAB"));
    Console.WriteLine("Kerberos trusted-realm acquisition and acceptance passed.");
}

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_SHORT_KDC") is { } shortKdc)
{
    static string Setting(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Missing short-ticket integration setting {name}.");

    await ClientLifecycleTests.ShortTicketAsync(shortKdc, Setting("KERBEROS_TEST_SHORT_CLIENT_KEYTAB"),
        Setting("KERBEROS_TEST_SHORT_SERVICE_KEYTAB"));
    Console.WriteLine("Kerberos upstream short-ticket renewal passed.");
}

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_PROFILE_KDC") is { } profileKdc)
{
    static string Setting(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Missing profile integration setting {name}.");

    await KdcProfileTests.RunAsync(profileKdc, Setting("KERBEROS_TEST_PROFILE_REALM"),
        Setting("KERBEROS_TEST_PROFILE_USERNAME"), Setting("KERBEROS_TEST_PROFILE_PASSWORD"),
        Setting("KERBEROS_TEST_PROFILE_CLIENT_KEYTAB"), Setting("KERBEROS_TEST_PROFILE_SERVICE_KEYTAB"),
        Setting("KERBEROS_TEST_PROFILE_SERVICE"));
}

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_EXCHANGE_METADATA") is { } exchangeMetadataReference)
{
    string metadataKdc = Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_LATEST_TCP")
        ?? throw new InvalidOperationException("Missing the MIT fixture endpoint for the exchange metadata comparison.");
    await ExchangeMetadataTests.RunAsync(metadataKdc, exchangeMetadataReference);
}

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_FIXTURES") is { } clientFixtureDirectory)
    await ClientInteropTests.RunAsync(clientFixtureDirectory);

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_DNS_KEYTAB") is { } clientDnsKeytab)
    await ClientInteropTests.VerifySystemDnsLoginAsync(clientDnsKeytab);

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_AD_TCP") is { } clientAdEndpoint)
{
    if (Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_AD_KEYTAB") is { } clientAdKeytab)
    {
        string realm = Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_AD_REALM")
            ?? throw new InvalidOperationException("Missing AD fixture realm.");
        await ClientAdInteropTests.VerifyExemptLoginAsync(clientAdEndpoint, realm, clientAdKeytab);
    }
    else
    {
        await ClientAdInteropTests.RunAsync(clientAdEndpoint);
    }
}

Console.WriteLine("Kerberos reference checks passed.");
