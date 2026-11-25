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

static void Bytes(byte[] expected, byte[] actual) => Equal(Convert.ToHexString(expected), Convert.ToHexString(actual));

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

bytes = Fixture("ticket");
Bytes(bytes, Ticket.Decode(bytes).Encode());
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
Equal(42u, KdcReplyPart.Decode(Fixture("encrypted-reply-part")).Nonce);
bytes = Fixture("krb-error");
Bytes(bytes, KerberosErrorMessage.Decode(bytes).Encode());
bytes = Fixture("krb-safe");
Bytes(bytes, KerberosSafeMessage.Decode(bytes).Encode());
bytes = Fixture("krb-priv");
Bytes(bytes, KerberosPrivateMessage.Decode(bytes).Encode());
bytes = Fixture("krb-priv-part");
Bytes(bytes, ProtectedMessageBody.DecodePrivate(bytes).EncodePrivate());
bytes = Fixture("krb-cred");
Bytes(bytes, KerberosCredentialMessage.Decode(bytes).Encode());
Bytes(Fixture("kpasswd-change-data"), new PasswordChangeData("newpassword"u8.ToArray(),
    new(PrincipalNameType.Principal, "testuser1"), "TEST.GOKRB5").Encode());
if (PasswordChangeReply.Decode(Fixture("kpasswd-reply")).PrivateMessage is null)
    throw new InvalidOperationException("Failed to decode kpasswd reply.");

var cache = CredentialCache.Decode(Fixture("ccache"));
Equal((byte)4, cache.Version);
Equal("testuser1", cache.DefaultPrincipal.Principal.ToString());
Equal("TEST.GOKRB5", cache.DefaultPrincipal.Realm);
Equal(3, cache.Entries.Count);
Equal(2, cache.GetEntries().Count());
using (var cachedClient = KerberosClient.FromCredentialCache(cache, new()))
    Equal("testuser1", cachedClient.Principal.ToString());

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

var gssKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, Convert.FromHexString("14f9bde6b50ec508201a97f74c4e5bd3"));
byte[] micPayload = Convert.FromHexString("deadbeef");
bytes = Fixture("gss-mic-acceptor");
GssMicToken mic = GssMicToken.Decode(bytes, true);
Equal(true, mic.Verify(micPayload, gssKey, 23));
Bytes(bytes, mic.Encode());
Bytes(Fixture("gss-mic-initiator"), GssMicToken.Create(micPayload, gssKey).Encode());
bytes = Fixture("gss-wrap-acceptor");
GssWrapToken wrap = GssWrapToken.Decode(bytes, true);
Equal(true, wrap.Verify(gssKey, 22));
Bytes(bytes, wrap.Encode());
Bytes(Fixture("gss-wrap-initiator"), GssWrapToken.Create(wrap.Payload, gssKey).Encode());

bytes = Fixture("gss-ap-req");
ApplicationRequest request = Spnego.DecodeKerberosRequest(bytes);
Equal("HTTP/host.test.gokrb5", request.Ticket.Service.ToString());
Equal(EncryptionType.Aes256CtsHmacSha1, request.Authenticator.Type);
Bytes(bytes, Spnego.EncodeKerberosRequest(request));
SpnegoInitialToken negotiate = new([Spnego.KerberosOid], bytes);
var (decoded, response) = Spnego.Decode(negotiate.Encode());
if (decoded?.MechanismToken is null || response is not null)
    throw new InvalidOperationException("Failed to decode the SPNEGO initial token.");
Equal(Spnego.KerberosOid, decoded.Mechanisms[0]);
Bytes(bytes, decoded.MechanismToken);
var complete = new SpnegoResponseToken(SpnegoState.AcceptCompleted, Spnego.KerberosOid);
Bytes(Convert.FromHexString("A1143012A0030A0100A10B06092A864886F712010202"), complete.Encode());
Equal(complete, Spnego.Decode(complete.Encode()).Response!);
Bytes(Convert.FromHexString("100000000000000000000000000000000000000030000000"),
    Spnego.AuthenticatorChecksum(GssContextFlags.Integrity | GssContextFlags.Confidentiality).Value);

Keytab keytab = Keytab.Decode(Fixture("pac-keytab"));
var (serviceKey, keyVersion) = keytab.GetEncryptionKey(PrincipalName.Parse("sysHTTP").Name, "TEST.GOKRB5", 2,
    EncryptionType.Aes256CtsHmacSha1);
Equal(2u, keyVersion);
byte[] reencodedKeytab = [.. Fixture("pac-keytab"), 0, 0, 0, 2];
reencodedKeytab[5] += 4;
Bytes(reencodedKeytab, keytab.Encode());
var pac = KerberosPac.Decode(Fixture("pac")).Verify(serviceKey);
Equal("testuser1", pac.Client.Name);
Equal("testuser1@test.gokrb5", pac.UpnDns!.Upn);
if (pac.GroupSids.Count == 0)
    throw new InvalidOperationException("Expected PAC group membership.");
Equal("lzhu", KerberosPac.DecodeLogonInfo(Fixture("pac-logon-ms")).EffectiveName);
Equal(26, KerberosPac.DecodeLogonInfo(Fixture("pac-logon-ms")).Groups.Count);
KerberosPac.DecodeLogonInfo(Fixture("pac-logon-trust"));

foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "profiles.txt")))
{
    string[] fields = line.Split(' ');
    EncryptionType type = (EncryptionType)int.Parse(fields[0], CultureInfo.InvariantCulture);
    byte[] expectedKey = Convert.FromHexString(fields[1]);
    byte[] payload = Convert.FromHexString(fields[2]);
    byte[] cipher = Convert.FromHexString(fields[3]);
    byte[] expectedChecksum = Convert.FromHexString(fields[4]);
    EncryptionKey key = KerberosCryptography.StringToKey(type, "pássword-value", "TEST.GOKRB5testuser");
    Bytes(expectedKey, key.Value);
    Bytes(expectedChecksum, KerberosCryptography.Checksum(payload, key, 11).Value);
    if (!KerberosCryptography.VerifyChecksum(payload, key, 11, new(KerberosCryptography.GetProfile(type).ChecksumType, expectedChecksum)))
        throw new InvalidOperationException("Failed to verify Go checksum.");
    byte[] padded = type == EncryptionType.Des3CbcSha1 ? new byte[(payload.Length + 7) / 8 * 8] : payload;
    payload.CopyTo(padded, 0);
    Bytes(padded, KerberosCryptography.Decrypt(cipher, key, 11));
    Bytes(padded, KerberosCryptography.Decrypt(KerberosCryptography.Encrypt(payload, key, 11), key, 11));
    cipher[^1] ^= 1;
    Fails(KerberosErrorCode.BadIntegrity, () => KerberosCryptography.Decrypt(cipher, key, 11));
}

var service = new KerberosService(Keytab.Decode(Fixture("service-keytab")));
Fails(KerberosErrorCode.MessageType, () => service.Accept(new byte[] { 0xFF }));
Fails(KerberosErrorCode.NoKey, () => service.Accept(Fixture("gss-ap-req")));

if (Environment.GetEnvironmentVariable("KERBEROS_TEST_KDC") is { } endpoint)
{
    static string Setting(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Missing integration setting {name}.");

    string realm = Setting("KERBEROS_TEST_REALM");
    string username = Setting("KERBEROS_TEST_USERNAME");
    string password = Setting("KERBEROS_TEST_PASSWORD");
    string spn = Setting("KERBEROS_TEST_SERVICE");
    var configuration = KerberosConfiguration.Parse($$"""
        [libdefaults]
        default_realm = {{realm}}
        udp_preference_limit = 1
        [realms]
        {{realm}} = {
            kdc = {{endpoint}}
        }
        """);
    using var client = KerberosClient.WithPassword(username, realm, password, configuration);
    bool expectPac = Environment.GetEnvironmentVariable("KERBEROS_TEST_EXPECT_PAC") == "1";
    var acceptor = new KerberosService(Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB")),
        new() { RequireValidPac = expectPac });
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
    Fails(KerberosErrorCode.Repeat, () => acceptor.Accept(first.Token));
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
    Console.WriteLine("Kerberos live KDC checks passed.");
}

Console.WriteLine("Kerberos reference checks passed.");
