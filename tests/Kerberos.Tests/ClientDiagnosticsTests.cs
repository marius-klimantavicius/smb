using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

public static class ClientDiagnosticsTests
{
    private const string Realm = "SMB.TEST";
    private const string Password = "synthetic-diagnostics-password";
    private const string Username = "fixture/É<&>😀";

    [Fact]
    public static async Task MatchesPinnedClientDiagnosticsAsync()
    {
        var configuration = KerberosConfiguration.Load(Reference("client-diagnostics.conf"));
        await using var passwordClient = KerberosClient.WithPassword(Username, Realm, Password, configuration,
            new KerberosClientOptions { DisablePaFxFast = true, AutoRenewTickets = false });
        var passwordDetails = Print(passwordClient);
        AssertFixture("print-password", NormalizeSessionId(passwordDetails));
        await using var noEndpoints = new RecordingWriter(failedWrite: 3);
        await ExpectDiagnosticsErrorAsync(passwordClient, noEndpoints, "diagnostics-no-endpoints-error");
        AssertWrites(noEndpoints, ReportSections(passwordDetails));

        await using var legacyOutput = new StringWriter();
        passwordClient.WriteDiagnostics(legacyOutput);
        using var legacy = JsonDocument.Parse(legacyOutput.ToString());
        if (!legacy.RootElement.GetProperty("Identity").GetProperty("HasPassword").GetBoolean() ||
            legacy.RootElement.GetProperty("Options").GetProperty("AutoRenewTickets").GetBoolean())
            throw new InvalidOperationException("The managed diagnostics snapshot changed.");

        var keytab = CreateKeytab();
        await using var keytabClient = KerberosClient.WithKeytab(Username, Realm, keytab, configuration,
            new KerberosClientOptions { AssumePreauthentication = true, AutoRenewTickets = false });
        AssertFixture("print-keytab", NormalizeSessionId(Print(keytabClient)));

        var cache = CredentialCache.Decode(Convert.FromHexString(File.ReadAllText(Reference("ccache.hex")).Trim()));
        await using var fileClient = KerberosClient.FromCredentialCache(cache, configuration, new KerberosClientOptions { AutoRenewTickets = false });
        await using var output = new StringWriter { NewLine = "\r\n" };
        await fileClient.DiagnosticsAsync(output);
        AssertFixture("diagnostics-file", output.ToString());
        await CheckReportWritesAsync(fileClient, output.ToString());

        await CheckDnsAndEnctypesAsync(configuration, keytab);
        await CheckSessionLifecycleAsync(configuration);
        await CheckPinnedSessionJsonAsync();
        await CheckDisposalAsync(configuration);
    }

    private static async Task CheckReportWritesAsync(KerberosClient client, string report)
    {
        var sections = ReportSections(report, includesKdcs: true);

        // Reenter a gate-protected client method from the writer with a bounded wait.
        void ReadCache() => Task.Run(client.GetServiceCacheMetadata).WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();

        await using var print = new RecordingWriter(failedWrite: 3, ReadCache);
        client.Print(print);
        AssertWrites(print, sections[..6]);

        await using var diagnostics = new RecordingWriter(failedWrite: 7, ReadCache);
        await client.DiagnosticsAsync(diagnostics);
        AssertWrites(diagnostics, sections);

        using var cancellation = new CancellationTokenSource();
        await using var cancelledWrite = new RecordingWriter(failedWrite: 1, cancellation.Cancel);
        await ExpectCancellationAsync(client.DiagnosticsAsync(cancelledWrite, cancellation.Token));
        AssertWrites(cancelledWrite, sections[..1]);

        await using var closed = new StreamWriter(Stream.Null);
        closed.Close();
        client.Print(closed);
        await client.DiagnosticsAsync(closed);
    }

    private static string[] ReportSections(string report, bool includesKdcs = false)
    {
        string[] headings = ["Credentials:\n", "\nTGT Sessions:\n", "\nService ticket cache:\n",
            "\nSettings:\n", "\nKrb5 config:\n", "\nKeytab:\n", "\nUDP KDCs: ", "\nTCP KDCs: "];
        var sections = new string[includesKdcs ? 8 : 6];
        var start = 0;
        for (var index = 0; index < sections.Length; index++)
        {
            var end = index + 1 == sections.Length
                ? report.Length
                : report.IndexOf(headings[index + 1], start, StringComparison.Ordinal) + 1;
            if (end <= start)
                throw new InvalidOperationException("Missing diagnostic report section.");
            sections[index] = report[start..end];
            start = end;
        }
        return sections;
    }

    private static void AssertWrites(RecordingWriter writer, string[] sections)
    {
        if (!writer.Attempts.SequenceEqual(sections))
            throw new InvalidOperationException($"Expected {sections.Length} separate report writes, received {writer.Attempts.Count}.");
        var expected = string.Concat(sections.Where((_, index) => index + 1 != writer.FailedWrite));
        if (writer.Written.ToString() != expected)
            throw new InvalidOperationException("The writer did not receive the expected report after its failed write.");
    }

    private static async Task CheckDnsAndEnctypesAsync(KerberosConfiguration configuration, Keytab keytab)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var resolver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var firstRow = File.ReadLines(Reference("credential-times.txt")).First();
        var identity = KerberosCredentials.DecodeGoGob(Convert.FromHexString(firstRow.AsSpan(0, firstRow.IndexOf('\t'))));
        identity.DisplayName = "Seeded identity <&> 😀";
        identity.SetAttribute("ignored", "synthetic-private-attribute");
        identity.AddAuthorizationAttribute("synthetic-private-authorization");
        await using var client = KerberosClient.WithCredentials(identity.WithKeytab(keytab), WithResolver(configuration, resolver),
            new KerberosClientOptions { AssumePreauthentication = true, DisablePaFxFast = true, AutoRenewTickets = false });
        identity.DisplayName = "Edited after construction";
        identity.WithPassword(Password);
        await using var output = new StringWriter();
        var responder = ReplyToDnsAsync(resolver, deadline.Token);
        var details = Print(client);
        await ExpectDiagnosticsErrorAsync(client, output, "diagnostics-keytab-error", deadline.Token);
        await responder;
        var diagnostics = output.ToString();
        AssertFixture("diagnostics-keytab", diagnostics);
        if (details != diagnostics[..diagnostics.IndexOf("UDP KDCs:", StringComparison.Ordinal)] || resolver.Available != 0)
            throw new InvalidOperationException("Print performed DNS discovery or emitted unexpected sections.");
    }

    private static async Task CheckSessionLifecycleAsync(KerberosConfiguration configuration)
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.Zero));
        var kdc = new FixtureKdc(clock);
        await using var client = KerberosClient.WithPassword("fixture", Realm, Password, configuration,
            new KerberosClientOptions { TimeProvider = clock, Transport = kdc, AutoRenewTickets = false });

        await client.LoginAsync();
        AssertFixture("print-session", PrintedSessions(client));
        clock.UtcNow = clock.UtcNow.AddMinutes(51);
        _ = await client.GetTicketGrantingTicketAsync();
        AssertSession(client, "2026-11-25T10:59:07Z", "2026-11-25T10:04:07Z");

        kdc.IncludeKeyExpiration = false;
        await client.AsExchangeAsync(client.CreateAsRequest());
        AssertSession(client, "2026-11-25T10:59:07Z", "0001-01-01T00:00:00Z");
        if (kdc.RequestCount != 3)
            throw new InvalidOperationException("Reading TGT session metadata made an unexpected exchange.");
    }

    private static void AssertSession(KerberosClient client, string endTime, string keyExpiration)
    {
        using var sessions = JsonDocument.Parse(PrintedSessions(client));
        var session = sessions.RootElement.EnumerateArray().Single();
        if (session.GetProperty("Realm").GetString() != Realm || session.GetProperty("EndTime").GetString() != endTime ||
            session.GetProperty("SessionKeyExpiration").GetString() != keyExpiration)
            throw new InvalidOperationException("TGT session metadata did not follow session replacement and renewal.");
    }

    private static async Task CheckPinnedSessionJsonAsync()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch.AddSeconds(5));
        await using var client = KerberosClient.WithPassword("fixture", "test0", Password, new KerberosConfiguration(),
            new KerberosClientOptions { TimeProvider = clock, Transport = new MultiSessionKdc(), AutoRenewTickets = false });
        await client.LoginAsync();
        await client.GetServiceTicketForRealmAsync("HTTP/test2.fixture", "test2");
        await client.GetServiceTicketForRealmAsync("HTTP/test1.fixture", "test1");
        var expected = File.ReadAllText(Reference("client-sessions-pinned.txt")).TrimEnd('\r', '\n');
        if (PrintedSessions(client) != expected)
            throw new InvalidOperationException("The three-session JSON differs from the pinned Go output.");
        ClientInteropTests.Passed("TestSessions_JSON", "exact upstream three-realm JSON via Client.Print");
    }

    private static string PrintedSessions(KerberosClient client)
    {
        var details = Print(client);
        const string sessionLabel = "TGT Sessions:\n";
        var start = details.IndexOf(sessionLabel, StringComparison.Ordinal) + sessionLabel.Length;
        var end = details.IndexOf("\nService ticket cache:", StringComparison.Ordinal);
        return details[start..end];
    }

    private static async Task CheckDisposalAsync(KerberosConfiguration configuration)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var alreadyCancelled = new CancellationTokenSource();
        alreadyCancelled.Cancel();
        using var resolver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await using var client = KerberosClient.WithPassword("fixture", Realm, Password, WithResolver(configuration, resolver));
        await using var output = new StringWriter();
        await ExpectCancellationAsync(client.DiagnosticsAsync(output, alreadyCancelled.Token));
        if (output.GetStringBuilder().Length != 0 || resolver.Available != 0)
            throw new InvalidOperationException("A cancelled diagnostic wrote output or queried DNS.");

        var diagnostic = client.DiagnosticsAsync(output, deadline.Token);
        await resolver.ReceiveAsync(deadline.Token);
        await client.DisposeAsync().AsTask().WaitAsync(deadline.Token);
        await ExpectCancellationAsync(diagnostic.WaitAsync(deadline.Token));

        try { client.Print(output); }
        catch (ObjectDisposedException) { return; }
        throw new InvalidOperationException("A disposed client printed details.");
    }

    private static async Task ExpectCancellationAsync(Task operation)
    {
        try { await operation; }
        catch (OperationCanceledException) { return; }
        throw new InvalidOperationException("Diagnostics completed despite cancellation.");
    }

    private static async Task ReplyToDnsAsync(UdpClient resolver, CancellationToken token)
    {
        var name = DnsDiscoveryTests.WireName("_kerberos._udp.SMB.TEST");
        for (var lookup = 1; lookup <= 2; lookup++)
        {
            var query = await resolver.ReceiveAsync(token);
            if (!query.Buffer.AsSpan(12).StartsWith(name))
                throw new InvalidOperationException("Diagnostics did not query the UDP service for both KDC sections.");
            var count = lookup == 1 ? 10 : 2;
            var answers = Enumerable.Range(1, count).Reverse().SelectMany(index =>
                DnsDiscoveryTests.Answer($"lookup-{lookup}-kdc-{index}.fixture", (ushort)(8800 + index), (ushort)index));
            byte[] response = [.. query.Buffer, .. answers];
            response[2] = 0x81;
            response[3] = 0x80;
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6), (ushort)count);
            await resolver.SendAsync(response, query.RemoteEndPoint, token);
        }
    }

    private static KerberosConfiguration WithResolver(KerberosConfiguration configuration, UdpClient resolver)
        => configuration with
        {
            Defaults = configuration.Defaults with { DnsLookupKdc = true },
            DnsResolvers = [new KerberosEndpoint("127.0.0.1", ((IPEndPoint)resolver.Client.LocalEndPoint!).Port)],
        };

    private static Keytab CreateKeytab()
    {
        var keytab = new Keytab();
        var timestamp = new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.FromMinutes(-210)).AddTicks(1_234_567);
        keytab.AddEntry("different/principal", Realm, Password, timestamp, 2, EncryptionType.Aes128CtsHmacSha1);
        keytab.AddEntry("different/principal", Realm, Password, timestamp, 3, EncryptionType.Aes256CtsHmacSha1);
        keytab.AddEntry("alice", "OTHER.TEST", Password, timestamp, 4, EncryptionType.Aes256CtsHmacSha384);
        return keytab;
    }

    private static async Task ExpectDiagnosticsErrorAsync(KerberosClient client, TextWriter output, string fixture,
        CancellationToken token = default)
    {
        try { await client.DiagnosticsAsync(output, token); }
        catch (KerberosException exception) when (exception.Code == KerberosErrorCode.Generic)
        {
            AssertFixture(fixture, exception.Message);
            return;
        }
        throw new InvalidOperationException("Diagnostics did not report the expected errors.");
    }

    private static string Print(KerberosClient client)
    {
        using var writer = new StringWriter { NewLine = "\r\n" };
        client.Print(writer);
        return writer.ToString();
    }

    private static string NormalizeSessionId(string details)
    {
        const string label = "  \"SessionID\": \"";
        var start = details.IndexOf(label, StringComparison.Ordinal) + label.Length;
        var stop = details.IndexOf('"', start);
        if (!Guid.TryParseExact(details[start..stop], "D", out _))
            throw new InvalidOperationException("The client did not generate a session ID.");
        return string.Concat(details.AsSpan(0, start), "fixture-session-id", details.AsSpan(stop));
    }

    private static string Reference(string name) => Path.Combine(AppContext.BaseDirectory, "Reference", name);

    private static void AssertFixture(string name, string actual)
    {
        var expected = File.ReadAllBytes(Reference($"client-{name}.txt"));
        if (name == "diagnostics-file")
            expected = Encoding.UTF8.GetBytes(CredentialCacheIdentityTests.LocalizeCacheFixtureTimes(Encoding.UTF8.GetString(expected)));
        if (!expected.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(actual)))
            throw new InvalidOperationException($"Client diagnostics differ from Go fixture {name}.\nExpected\n{Encoding.UTF8.GetString(expected)}\nActual\n{actual}");
    }

    private sealed class ManualClock : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; }

        public ManualClock(DateTimeOffset now)
        {
            UtcNow = now;
        }
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }

    private sealed class RecordingWriter : TextWriter
    {
        private readonly Action? _onFirstWrite;

        public override Encoding Encoding => Encoding.UTF8;
        public int FailedWrite { get; }
        public List<string> Attempts { get; }
        public StringBuilder Written { get; }

        public RecordingWriter(int failedWrite, Action? onFirstWrite = null)
        {
            _onFirstWrite = onFirstWrite;
            FailedWrite = failedWrite;
            Attempts = [];
            Written = new StringBuilder();
        }

        public override void Write(string? value)
        {
            if (Attempts.Count == 8 || value is null || value.Length > 8192)
                throw new InvalidOperationException("Unexpected diagnostic write.");
            Attempts.Add(value);
            if (Attempts.Count == 1)
                _onFirstWrite?.Invoke();
            if (Attempts.Count == FailedWrite)
                throw new IOException("Synthetic writer failure.");
            Written.Append(value);
        }

        public override async Task WriteAsync(ReadOnlyMemory<char> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            Write(buffer.ToString());
        }
    }

    private sealed class FixtureKdc : IKdcTransport
    {
        private static readonly EncryptionKey SessionKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, new byte[16]);

        private readonly ManualClock _clock;
        public int RequestCount { get; private set; }
        public bool IncludeKeyExpiration { get; set; } = true;

        public FixtureKdc(ManualClock clock)
        {
            _clock = clock;
        }

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> encoded, CancellationToken cancellationToken)
        {
            RequestCount++;
            var request = KdcRequest.Decode(encoded);
            var initial = request.Type == KdcRequestType.Authentication;
            var principal = request.Body.Client!;
            var service = request.Body.Service!;
            var key = initial
                ? KerberosCryptography.StringToKey(SessionKey.Type, Password, principal.GetSalt(realm))
                : SessionKey;
            var now = _clock.UtcNow;
            var part = new KdcReplyPart(SessionKey, request.Body.Nonce, default, now, now.AddHours(1), realm, service)
            {
                KeyExpiration = IncludeKeyExpiration ? now.AddMinutes(5) : null,
                RenewUntil = now.AddHours(3),
                ApplicationTag = initial ? 25 : 26,
            };
            var ticket = new Ticket(5, realm, service, new EncryptedData(SessionKey.Type, 1, [1, 2, 3]));
            var reply = new KdcReply(request.Type, realm, principal, ticket,
                KerberosCryptography.Encrypt(part.Encode(), key, initial ? 3u : 8u));
            return ValueTask.FromResult(reply.Encode());
        }
    }

    private sealed class MultiSessionKdc : IKdcTransport
    {
        private static readonly EncryptionKey SessionKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, new byte[16]);

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> encoded, CancellationToken cancellationToken)
        {
            var request = KdcRequest.Decode(encoded);
            var principal = request.Body.Client ?? new PrincipalName(PrincipalNameType.Principal, "fixture");
            var service = request.Body.Service!;
            var initial = request.Type == KdcRequestType.Authentication;
            var index = service.Components[0] == "krbtgt" ? service.Components[1][^1] - '0' : realm[^1] - '0';
            var auth = DateTimeOffset.UnixEpoch.AddSeconds(index);
            var key = initial ? KerberosCryptography.StringToKey(SessionKey.Type, Password, principal.GetSalt(realm)) : SessionKey;
            var part = new KdcReplyPart(SessionKey, request.Body.Nonce, default, auth, auth.AddSeconds(10), realm, service)
            {
                RenewUntil = auth.AddSeconds(20),
                KeyExpiration = auth.AddSeconds(30),
                ApplicationTag = initial ? 25 : 26,
            };
            var ticket = new Ticket(5, realm, service, new EncryptedData(SessionKey.Type, 1, [1, 2, 3]));
            var reply = new KdcReply(request.Type, "test0", principal, ticket,
                KerberosCryptography.Encrypt(part.Encode(), key, initial ? 3u : 8u));
            return ValueTask.FromResult(reply.Encode());
        }
    }
}
