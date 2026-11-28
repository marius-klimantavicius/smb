using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Smb.Kerberos;

public static class KerberosServiceTests
{
    private static readonly TimeSpan Skew = TimeSpan.FromSeconds(1);

    [Fact]
    public static async Task CreatesAuthenticatorFromFileCacheAsync()
    {
        var cache = KerberosTestFixtures.Cache();
        const string service = "HTTP/host.test.gokrb5";
        const string realm = "TEST.GOKRB5";

        var configuration = new KerberosConfiguration { Defaults = new KerberosLibraryDefaults { DefaultRealm = realm, DnsLookupKdc = false } };
        var clock = new FixedClock(DateTimeOffset.FromUnixTimeSeconds(1499880399));
        await using var client = KerberosClient.FromCredentialCache(cache, configuration, new KerberosClientOptions { TimeProvider = clock, AutoRenewTickets = false });
        if (!client.TryGetCachedTicket(service, out var ticket) || ticket is null)
            throw new InvalidOperationException("Expected the upstream FILE cache service ticket at the fixture time.");

        try
        {
            if (ticket.SessionKey.Type != EncryptionType.Aes256CtsHmacSha1)
                throw new InvalidOperationException("Expected the upstream AES-256 service session enctype.");

            await CheckPositiveSequenceAsync(useSubkey: false);
            await CheckPositiveSequenceAsync(useSubkey: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ticket.SessionKey.Value);
        }

        async Task CheckPositiveSequenceAsync(bool useSubkey)
        {
            // Zero is a valid draw. Four zero draws have probability below 2^-119.
            for (var attempt = 0; attempt < 4; attempt++)
            {
                var context = await client.CreateSpnegoTokenAsync(service, useSubkey: useSubkey, wrapSpnego: false);
                try
                {
                    CheckContext(context, ticket, service, useSubkey);
                    if (context.Authenticator.SequenceNumber > 0)
                        return;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(context.SessionKey.Value);
                }
            }

            throw new InvalidOperationException($"No positive SPNEGO sequence was observed with useSubkey={useSubkey}.");
        }
    }

    // These cover the verifier's decisions over decoded metadata without calling Verify.
    [Fact]
    public static void ChecksClientPrincipalAndTicketLifetime()
    {
        var ticket = Ticket.Decode(KerberosTestFixtures.Hex("ticket"));
        var authenticator = KerberosAuthenticator.Decode(KerberosTestFixtures.Hex("authenticator"));
        var client = authenticator.Client;
        KerberosService.ValidateClientPrincipal(client, client with { Type = PrincipalNameType.Unknown });
        ExpectError(KerberosErrorCode.BadMatch, () => KerberosService.ValidateClientPrincipal(client, new PrincipalName(client.Type, "different-fixture-principal")));

        var now = authenticator.Time;
        var start = now.AddMinutes(-1);
        var end = now.AddMinutes(1);
        var flags = default(KerberosFlags).With(KerberosIana.FlagIndex.Forwardable);
        ticket.ValidateLifetime(start, end, flags, Skew, now);
        ExpectError(KerberosErrorCode.TicketNotYetValid, () => ticket.ValidateLifetime(start, end, flags.With(KerberosIana.FlagIndex.Invalid), Skew, now));
    }

    [Fact]
    public static void RejectsMismatchedServiceRequest()
    {
        var keytab = Keytab.Decode(KerberosTestFixtures.Hex("service-keytab"));
        var fixture = KerberosTestFixtures.Hex("service-badmatch-ap-req");
        var capturedAt = DateTimeOffset.Parse("2026-11-25T15:13:55.5774278Z", CultureInfo.InvariantCulture);
        var service = new KerberosService(keytab, new KerberosServiceOptions { ClientAddress = IPAddress.Loopback, TimeProvider = new FixedClock(capturedAt), });
        var request = ApplicationRequest.Decode(fixture);
        ExpectError(KerberosErrorCode.BadMatch, () => service.Verify(request));
    }

    internal static async Task RunNativeAsync(string oracle, Keytab keytab, string keytabPath, bool expectPac)
    {
        await using var input = Console.OpenStandardInput();
        using var buffer = new MemoryStream();
        await input.CopyToAsync(buffer);
        if (buffer.Length == 0)
            throw new InvalidOperationException("Expected a native MIT AP-REQ on standard input.");

        ReadOnlyMemory<byte> wire = buffer.GetBuffer().AsMemory(0, checked((int)buffer.Length));

        var clientAddress = Environment.GetEnvironmentVariable("KERBEROS_TEST_SERVICE_METADATA_ADDRESS");
        var address = clientAddress is null ? IPAddress.Loopback : IPAddress.Parse(clientAddress);
        var verifier = new KerberosService(keytab, new KerberosServiceOptions { RequireValidPac = expectPac, ClientAddress = address, RequireHostAddress = clientAddress is not null, });
        var accepted = verifier.Verify(ApplicationRequest.Decode(wire));

        try
        {
            if (expectPac && accepted.Pac is null)
                throw new InvalidOperationException("Expected a verified PAC in the native MIT request.");

            await CompareGoMetadataAsync(oracle, keytabPath, new IPEndPoint(address, 0), wire,
                accepted.Ticket ?? throw new InvalidOperationException("Missing ticket metadata."),
                accepted.Authenticator ?? throw new InvalidOperationException("Missing authenticator metadata."), accepted.Pac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(accepted.SessionKey);
        }

        Console.WriteLine("Accepted MIT AP-REQ metadata matches pinned Go.");
    }

    internal static async Task RunLiveAsync(KerberosClient client, Keytab keytab, string spn, string username, string realm)
    {
        var ordinary = await client.CreateSpnegoTokenAsync(spn, wrapSpnego: false);
        var withSubkey = await client.CreateSpnegoTokenAsync(spn, useSubkey: true, wrapSpnego: false);
        var servicePrincipal = PrincipalName.Parse(spn).Name.ToString();
        var ticket = await client.GetCachedTicketAsync(servicePrincipal) ?? throw new InvalidOperationException($"Expected an issued service ticket for {spn}.");

        try
        {
            var request = CheckContext(ordinary, ticket, servicePrincipal, useSubkey: false);
            var subkeyRequest = CheckContext(withSubkey, ticket, servicePrincipal, useSubkey: true);
            var options = new KerberosServiceOptions { ClientAddress = IPAddress.Loopback, RequireValidPac = false, TimeProvider = new FixedClock(ordinary.Authenticator.Time), MaxClockSkew = Skew, };

            var defaultService = new KerberosService(keytab, options);
            CheckAccepted(defaultService.Verify(request), request, ordinary.Authenticator, ticket, username, realm);
            ExpectError(KerberosErrorCode.Repeat, () => defaultService.Verify(request));

            var explicitService = new KerberosService(keytab, options with { KeytabPrincipal = servicePrincipal, TimeProvider = new FixedClock(withSubkey.Authenticator.Time), });
            CheckAccepted(explicitService.Verify(subkeyRequest), subkeyRequest, withSubkey.Authenticator, ticket, username, realm);

            var wrongPrincipal = new KerberosService(keytab, options with { KeytabPrincipal = "foo" });
            ExpectError(KerberosErrorCode.NoKey, () => wrongPrincipal.Verify(request), "Looking for \"foo\" realm");

            CheckAt(request, KerberosErrorCode.ClockSkew, ordinary.Authenticator.Time.Add(Skew).AddSeconds(1));
            CheckAt(request, KerberosErrorCode.TicketExpired, ticket.EndTime.Add(Skew).AddSeconds(1));

            var (start, auth) = ReadTicketStart(request.Ticket, keytab);
            var premature = (start ?? auth).Subtract(Skew).AddSeconds(-1);
            var expected = start.HasValue ? KerberosErrorCode.TicketNotYetValid : KerberosErrorCode.ClockSkew;
            CheckAt(request, expected, premature);

            // Align both clocks to exercise the ticket's lower bound independently of authenticator skew.
            var early = KerberosAuthenticator.Create(ticket.ClientRealm, ticket.Client, new FixedClock(premature));
            var earlyRequest = ApplicationRequest.Create(request.Ticket, ticket.SessionKey, early);
            CheckAt(earlyRequest, KerberosErrorCode.TicketNotYetValid, premature);
            Console.WriteLine($"Kerberos premature service ticket ({(start.HasValue ? "explicit" : "omitted")} start): {expected}.");

            void CheckAt(ApplicationRequest presented, KerberosErrorCode code, DateTimeOffset now)
            {
                var service = new KerberosService(keytab, options with { TimeProvider = new FixedClock(now) });
                ExpectError(code, () => service.Verify(presented));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ordinary.SessionKey.Value);
            CryptographicOperations.ZeroMemory(withSubkey.SessionKey.Value);
            CryptographicOperations.ZeroMemory(ticket.SessionKey.Value);
        }
    }

    private static (DateTimeOffset? Start, DateTimeOffset Auth) ReadTicketStart(Ticket ticket, Keytab keytab)
    {
        var (serviceKey, _) = keytab.GetEncryptionKey(ticket.Service, ticket.Realm, ticket.EncryptedPart.KeyVersion, ticket.EncryptedPart.Type);
        try
        {
            var part = ticket.Decrypt(serviceKey);
            CryptographicOperations.ZeroMemory(part.Key.Value);
            return (part.StartTime, part.AuthTime);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serviceKey.Value);
        }
    }

    private static ApplicationRequest CheckContext(KerberosClientContext context, KerberosServiceTicket ticket, string service, bool useSubkey)
    {
        var request = SpnegoNegotiationTests.CheckApplicationToken(context.Token, service, ticket.Ticket.Realm, ticket.SessionKey.Type);
        var keySize = KerberosCryptography.GetProfile(ticket.SessionKey.Type).KeySize;
        var authenticator = context.Authenticator;
        var hasExpectedSubkey = authenticator.Subkey is { } subkey && subkey.Type == ticket.SessionKey.Type && subkey.Value.Length == keySize && subkey.Value.AsSpan().IndexOfAnyExcept((byte)0) >= 0;
        if (authenticator.Checksum?.Type != 32771 || !authenticator.Client.Matches(ticket.Client) || authenticator.Realm != ticket.ClientRealm || authenticator.SequenceNumber is < 0 or > 0x3fffffff ||
            authenticator.Microseconds != authenticator.Time.Ticks % TimeSpan.TicksPerSecond / TimeSpan.TicksPerMicrosecond ||
            (useSubkey ? !hasExpectedSubkey : authenticator.Subkey is not null))
        {
            throw new InvalidOperationException("Unexpected SPNEGO application authenticator metadata.");
        }

        return request;
    }

    private static void CheckAccepted(KerberosAcceptance accepted, ApplicationRequest request, KerberosAuthenticator sent, KerberosServiceTicket issued, string username, string realm)
    {
        try
        {
            if (accepted.Username != username || accepted.Realm != realm || accepted.ValidUntil != issued.EndTime || accepted.Credentials is not { Authenticated: true } credentials ||
                credentials.Username != username || credentials.Realm != realm || credentials.ValidUntil != issued.EndTime)
            {
                throw new InvalidOperationException("The service returned unexpected authenticated identity metadata.");
            }

            if (accepted.Ticket is not { } ticket || accepted.Authenticator is not { } authenticator || ticket.Version != request.Ticket.Version || ticket.Realm != request.Ticket.Realm ||
                !ticket.Service.Matches(request.Ticket.Service) || ticket.ClientRealm != issued.ClientRealm ||
                !ticket.Client.Matches(issued.Client) || ticket.AuthTime != issued.AuthTime ||
                ticket.StartTime != issued.StartTime || ticket.EndTime != issued.EndTime ||
                ticket.RenewUntil != issued.RenewUntil || ticket.Flags.Value != issued.Flags.Value ||
                authenticator.Version != sent.Version || authenticator.Realm != sent.Realm ||
                !authenticator.Client.Matches(sent.Client) ||
                authenticator.Time != DateTimeOffset.FromUnixTimeSeconds(sent.Time.ToUnixTimeSeconds()) ||
                authenticator.Microseconds != sent.Microseconds || authenticator.SequenceNumber != sent.SequenceNumber ||
                authenticator.ChecksumType != sent.Checksum?.Type || authenticator.SubkeyType != sent.Subkey?.Type ||
                authenticator.HasAuthorizationData != sent.HasAuthorizationData ||
                !authenticator.AuthorizationDataTypes.SequenceEqual(sent.AuthorizationData.Select(entry => entry.Type)))
            {
                throw new InvalidOperationException("The service returned unexpected ticket or authenticator metadata.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(accepted.SessionKey);
        }
    }

    private static async Task CompareGoMetadataAsync(
        string oracle,
        string keytabPath,
        IPEndPoint endpoint,
        ReadOnlyMemory<byte> request,
        KerberosTicketMetadata ticket,
        KerberosAuthenticatorMetadata authenticator,
        VerifiedKerberosPac? pac)
    {
        var startInfo = new ProcessStartInfo(oracle) { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, };
        startInfo.ArgumentList.Add(keytabPath);
        startInfo.ArgumentList.Add(endpoint.ToString());

        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start the Go service metadata oracle.");
        var output = process.StandardOutput.ReadToEndAsync();
        await process.StandardInput.BaseStream.WriteAsync(request);
        process.StandardInput.Close();
        await process.WaitForExitAsync();

        var json = await output;
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"The Go service metadata oracle exited with {process.ExitCode}.");

        var actual = JsonSerializer.SerializeToNode(new
        {
            Ticket = new
            {
                ticket.Version,
                ticket.Realm,
                Service = Principal(ticket.Service),
                ticket.ClientRealm,
                Client = Principal(ticket.Client),
                Flags = ticket.Flags.ToByteArray(),
                ticket.Flags.BitLength,
                ticket.Transited,
                AuthTime = ticket.AuthTime.ToUnixTimeSeconds(),
                EncodedStartTime = ticket.EncodedStartTime?.ToUnixTimeSeconds(),
                StartTime = ticket.StartTime.ToUnixTimeSeconds(),
                EndTime = ticket.EndTime.ToUnixTimeSeconds(),
                RenewUntil = ticket.RenewUntil?.ToUnixTimeSeconds(),
                ticket.Addresses,
                ticket.AuthorizationDataTypes,
            },
            Authenticator = new
            {
                authenticator.Version,
                authenticator.Realm,
                Client = Principal(authenticator.Client),
                Time = authenticator.Time.ToUnixTimeSeconds(),
                authenticator.Microseconds,
                authenticator.SequenceNumber,
                authenticator.ChecksumType,
                authenticator.SubkeyType,
                authenticator.HasAuthorizationData,
                authenticator.AuthorizationDataTypes,
            },
            Pac = pac is null ? null : new { pac.Logon.EffectiveName, pac.Logon.UserId, pac.Logon.PrimaryGroupId, pac.GroupSids, },
        })!.AsObject();
        var expected = JsonNode.Parse(json)!.AsObject();
        foreach (var (field, value) in actual)
        {
            if (!expected.ContainsKey(field) || !JsonNode.DeepEquals(expected[field], value))
                throw new InvalidOperationException($"Accepted {field} metadata differs from pinned Go.");
        }

        static object Principal(PrincipalName name) => new { Type = (int)name.Type, name.Components };
    }

    private static void ExpectError(KerberosErrorCode code, Func<KerberosAcceptance> verify, string? message = null) => ExpectError(code, () => CryptographicOperations.ZeroMemory(verify().SessionKey), message);

    private static void ExpectError(KerberosErrorCode code, Action decide, string? message = null)
    {
        try
        {
            decide();
        }
        catch (KerberosException exception) when (exception.Code == code && (message is null || exception.Message.Contains(message, StringComparison.Ordinal)))
        {
            return;
        }

        throw new InvalidOperationException($"Expected Kerberos error {code}.");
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
}
