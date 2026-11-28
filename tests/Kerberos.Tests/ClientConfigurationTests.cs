using Smb.Kerberos;

public static class ClientConfigurationTests
{
    private const string Realm = "TEST.GOKRB5";
    private const string Username = "fixture";
    private const string Password = "password";
    private const string MissingCredentials = "client has neither a keytab nor a password set and no session";
    private const string MissingKdcs = "client krb5 config does not have any defined KDCs for the default realm";

    [Fact]
    public static async Task AppliesClientConfigurationAsync()
    {
        CheckSettingsJson();
        ClientInteropTests.Passed("TestAssumePreauthentication", "true and false client options and exact settings JSON");
        var emptyRealm = new KerberosRealmConfiguration(Realm);
        var populatedRealm = emptyRealm with { Kdcs = ["kdc.fixture:88"] };
        var configured = new KerberosConfiguration { Defaults = new KerberosLibraryDefaults { DefaultRealm = Realm }, Realms = [populatedRealm] };
        var emptyFirst = configured with { Realms = [emptyRealm, populatedRealm] };
        var options = new KerberosClientOptions { AutoRenewTickets = false };
        var keytab = new Keytab();
        keytab.AddEntry(Username, Realm, Password, DateTimeOffset.UnixEpoch, 1, EncryptionType.Aes128CtsHmacSha1);
        var credentials = new KerberosCredentials(Username, Realm).WithPassword(Password);
        credentials.Username = string.Empty;
        var reference = Path.Combine(AppContext.BaseDirectory, "Reference");
        var cache = CredentialCache.Decode(Convert.FromHexString(File.ReadAllText(Path.Combine(reference, "ccache.hex")).Trim()));

        KerberosClient WithPassword(string username, string realm, string password, KerberosConfiguration configuration)
            => KerberosClient.WithPassword(username, realm, password, configuration, options);

        foreach (var line in File.ReadLines(Path.Combine(reference, "client-configuration.txt")))
        {
            var fields = line.Split('\t', 2);
            var name = fields[0];
            var expectedError = fields.Length == 2 ? fields[1] : null;
            await using var client = name switch
            {
                "password" => WithPassword(Username, Realm, Password, configured),
                "empty-username" => WithPassword(string.Empty, string.Empty, string.Empty, configured),
                "empty-realm" => WithPassword(Username, string.Empty, string.Empty, configured),
                "empty-password" => WithPassword(Username, Realm, string.Empty, configured),
                "empty-credential-username" => KerberosClient.WithCredentials(credentials, configured, options),
                "empty-keytab" => KerberosClient.WithKeytab(Username, Realm, new Keytab(), configured, options),
                "keytab" => KerberosClient.WithKeytab(Username, Realm, keytab, configured, options),
                "first-realm-empty" => WithPassword(Username, Realm, Password, emptyFirst),
                "unlisted-realm" => WithPassword(Username, Realm.ToLowerInvariant(), Password, emptyFirst),
                "dns-kdc" => WithPassword(Username, Realm, Password,
                    emptyFirst with { Defaults = configured.Defaults with { DnsLookupKdc = true } }),
                "first-realm-populated" => WithPassword(Username, Realm, Password, configured with { Realms = [populatedRealm, emptyRealm] }),
                "cached-session" => KerberosClient.FromCredentialCache(cache, configured, options),
                _ => throw new InvalidOperationException($"Unknown client configuration fixture {name}."),
            };

            CheckConfiguration(client, name, expectedError);
            if (name == "cached-session")
                ClientInteropTests.Passed("TestNewFromCCache", "upstream FILE fixture construction and configured session");
            if (expectedError is not null)
                await ExpectKerberosErrorAsync(() => client.LoginAsync(), KerberosErrorCode.Generic, expectedError);
        }

        await using (var client = WithPassword(Username, Realm, Password, emptyFirst))
            await ExpectKerberosErrorAsync(() => client.AffirmLoginAsync(), KerberosErrorCode.Generic, MissingKdcs);

        var transportOptions = options with { Transport = new StubTransport() };
        await using (var client = KerberosClient.WithPassword(Username, Realm, Password, emptyFirst, transportOptions))
        {
            CheckConfiguration(client, "injected transport", MissingKdcs);
            await ExpectKerberosErrorAsync(() => client.LoginAsync(), KerberosErrorCode.ClientPrincipalUnknown);
            await ExpectKerberosErrorAsync(() => client.AsExchangeAsync(client.CreateAsRequest()), KerberosErrorCode.ClientPrincipalUnknown);
        }

        await using (var client = KerberosClient.WithPassword(Username, Realm, string.Empty, emptyFirst, transportOptions))
            await ExpectKerberosErrorAsync(() => client.AffirmLoginAsync(), KerberosErrorCode.Generic, MissingCredentials);

        var endTime = cache.GetEntry(new PrincipalName(PrincipalNameType.ServiceInstance, $"krbtgt/{Realm}"))!.EndTime;
        await using (var client = KerberosClient.FromCredentialCache(cache, configured, transportOptions with { TimeProvider = new FixedClock(endTime) }))
            await client.LoginAsync();
        await using (var client = KerberosClient.FromCredentialCache(cache, configured, transportOptions with { TimeProvider = new FixedClock(endTime.AddTicks(1)) }))
        {
            CheckConfiguration(client, "expired cached session", null);
            await ExpectKerberosErrorAsync(() => client.LoginAsync(), KerberosErrorCode.NoKey);
        }
    }

    private static void CheckSettingsJson()
    {
        var options = new KerberosClientOptions
        {
            AutoRenewTickets = false,
            TimeProvider = new FixedClock(DateTimeOffset.UnixEpoch),
            Transport = new StubTransport(),
            Logger = _ => throw new InvalidOperationException("Settings JSON invoked the logger."),
        };
        foreach (var fast in new[] { "false", "true" })
        foreach (var preauthentication in new[] { "false", "true" })
        {
            var expected = $"{{\n  \"DisablePAFXFast\": {fast},\n  \"AssumePreAuthentication\": {preauthentication}\n}}";
            var actual = (options with
            {
                DisablePaFxFast = bool.Parse(fast),
                AssumePreauthentication = bool.Parse(preauthentication),
            }).ToJson();
            if (!string.Equals(expected, actual, StringComparison.Ordinal))
                throw new InvalidOperationException($"Expected settings JSON {expected}, received {actual}.");
        }
    }

    private static void CheckConfiguration(KerberosClient client, string name, string? expectedError)
    {
        var configured = client.TryValidateConfiguration(out var error);
        if (configured != (expectedError is null) || error != expectedError)
            throw new InvalidOperationException($"Unexpected configuration result for {name}. Received {configured}, {error}.");
    }

    private static async Task ExpectKerberosErrorAsync(Func<Task> exchange, KerberosErrorCode code, string? message = null)
    {
        try { await exchange(); }
        catch (KerberosException exception) when (exception.Code == code && (message is null || exception.Message == message)) { return; }
        throw new InvalidOperationException($"Expected Kerberos error {code} {message}.");
    }

    private sealed class FixedClock : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedClock(DateTimeOffset now)
        {
            _now = now;
        }

        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class StubTransport : IKdcTransport
    {
        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken = default)
        {
            if (realm != Realm || KdcRequest.Decode(request).Type != KdcRequestType.Authentication)
                throw new InvalidOperationException("Expected the client's AS request.");
            throw new KerberosException(KerberosErrorCode.ClientPrincipalUnknown, "Fixture transport reached.");
        }
    }
}
