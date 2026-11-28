using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using Smb.Kerberos;

public static class ClientLifecycleTests
{
    [Fact]
    public static async Task CancelsInFlightClientRequestsAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var transport = new BlockingTransport();
        var configuration = new KerberosConfiguration();
        await using var client = KerberosClient.WithPassword("fixture", "TEST", "unusable", configuration,
            new KerberosClientOptions { Transport = transport });
        var login = client.LoginAsync();
        await transport.Entered.Task.WaitAsync(deadline.Token);
        await client.DisposeAsync().AsTask().WaitAsync(deadline.Token);

        try
        {
            await login;
            throw new InvalidOperationException("Client disposal did not cancel AS-REQ.");
        }
        catch (OperationCanceledException)
        {
        }

        if (!transport.Cancelled)
            throw new InvalidOperationException("Cancellation did not reach the KDC transport.");
        if (client.TryValidateConfiguration(out var error) || error is null)
            throw new InvalidOperationException("The disposed client still reported a configured identity.");
    }

    internal static async Task CrossRealmAsync(string homeKdc, string resourceKdc, string keytab, string serviceKeytab)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var config = KerberosConfiguration.Parse($$"""
            [libdefaults]
            default_realm = TEST.GOKRB5
            udp_preference_limit = 1
            default_tkt_enctypes = aes256-cts-hmac-sha1-96
            default_tgs_enctypes = aes256-cts-hmac-sha1-96
            [realms]
            TEST.GOKRB5 = {
                kdc = {{homeKdc}}
            }
            RESDOM.GOKRB5 = {
                kdc = {{resourceKdc}}
            }
            [domain_realm]
            .resdom.gokrb5 = RESDOM.GOKRB5
            """);
        await using var client = KerberosClient.WithKeytab("testuser1", "TEST.GOKRB5", Keytab.Load(keytab), config);
        await client.LoginAsync(deadline.Token);
        const string service = "HTTP/host.resdom.gokrb5";
        var ticket = await client.GetServiceTicketAsync(service, deadline.Token);
        if (ticket.Ticket.Service.ToString() != service || ticket.Ticket.Realm != "RESDOM.GOKRB5" ||
            ticket.SessionKey.Type != EncryptionType.Aes256CtsHmacSha1)
            throw new InvalidOperationException("Unexpected trusted-realm service ticket.");
        var token = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
        var accepted = new KerberosService(Keytab.Load(serviceKeytab)).Accept(token.Token);
        if (accepted.Username != "testuser1" || accepted.Realm != "TEST.GOKRB5" ||
            !accepted.SessionKey.AsSpan().SequenceEqual(token.SessionKey.Value))
            throw new InvalidOperationException("Trusted-realm initiator and acceptor disagreed.");
    }

    internal static async Task ShortTicketAsync(string endpoint, string keytab, string serviceKeytab)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(135));
        var config = KerberosConfiguration.Parse($$"""
            [libdefaults]
            default_realm = TEST.GOKRB5
            udp_preference_limit = 1
            preferred_preauth_types = 16
            default_tkt_enctypes = aes256-cts-hmac-sha1-96
            default_tgs_enctypes = aes256-cts-hmac-sha1-96
            [realms]
            TEST.GOKRB5 = {
                kdc = {{endpoint}}
            }
            """);
        const string realm = "TEST.GOKRB5";
        const string service = "HTTP/host.test.gokrb5";
        var timerClock = new CountingClock();
        await using var client = KerberosClient.WithKeytab("testuser2", realm, Keytab.Load(keytab), config,
            new KerberosClientOptions { TimeProvider = timerClock });
        await client.LoginAsync(deadline.Token);
        var end = client.GetSessionTimes(realm)!.EndTime;
        var serviceAcceptor = new KerberosService(Keytab.Load(serviceKeytab));
        var clock = Stopwatch.StartNew();
        var refreshes = 0;

        for (var sample = 1; sample <= 24; sample++)
        {
            var delay = TimeSpan.FromSeconds(5 * sample) - clock.Elapsed;
            if (delay > TimeSpan.Zero)
                await Task.Delay(delay, deadline.Token);
            var newEnd = client.GetSessionTimes(realm)!.EndTime;
            if (newEnd <= DateTimeOffset.UtcNow)
                throw new InvalidOperationException("A short ticket-granting ticket expired before refresh.");
            if (newEnd > end)
            {
                refreshes++;
                end = newEnd;
            }

            var ticket = await client.GetServiceTicketAsync(service, deadline.Token);
            if (ticket.Ticket.Service.ToString() != service || ticket.SessionKey.Type != EncryptionType.Aes256CtsHmacSha1)
                throw new InvalidOperationException("The short-ticket service principal or enctype changed during renewal.");
            var token = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
            var accepted = serviceAcceptor.Accept(token.Token);
            if (accepted.Username != "testuser2" || !accepted.SessionKey.AsSpan().SequenceEqual(token.SessionKey.Value))
                throw new InvalidOperationException("The automatically renewed client failed a service exchange.");
            if (timerClock.Created != 1)
                throw new InvalidOperationException("Ticket renewal did not reuse the original client timer.");
        }

        if (refreshes < 2)
            throw new InvalidOperationException("The short-ticket fixture did not advance the TGT expiration at least twice.");
        ClientInteropTests.Passed("TestClient_AutoRenew_Goroutine",
            $"24 samples in 120 seconds, {refreshes} observed refreshes, one timer, SPN and AES-256");
    }

    internal static async Task SharedSessionAndDisposalAsync(string endpoint, Keytab keytab, CancellationToken token)
    {
        const string realm = "TEST.GOKRB5";
        const string service = "HTTP/host.test.gokrb5";
        var configuration = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults
            {
                DefaultRealm = realm, UdpPreferenceLimit = 1, NoAddresses = true,
                TicketLifetime = TimeSpan.FromSeconds(6), RenewLifetime = TimeSpan.FromMinutes(1),
            },
            Realms = [new KerberosRealmConfiguration(realm) { Kdcs = [endpoint] }],
        };
        var observer = new RenewalTransport(new KdcTransport(configuration));
        await using var client = KerberosClient.WithKeytab("testuser1", realm, keytab, configuration,
            new KerberosClientOptions { Transport = observer });
        await client.LoginAsync(token);
        _ = await client.GetServiceTicketAsync(service, token);
        var originalEnd = client.GetSessionTimes(realm)!.EndTime;
        await observer.Started.Task.WaitAsync(TimeSpan.FromSeconds(10), token);
        var readers = Enumerable.Range(0, 10).Select(_ => ReadSessionAsync()).ToArray();
        observer.Resume.TrySetResult();
        await Task.WhenAll(readers);
        if (client.GetSessionTimes(realm)!.EndTime <= originalEnd || observer.Completed == 0)
            throw new InvalidOperationException("Concurrent TGT lookups did not observe a successful renewal.");
        ClientInteropTests.Passed("TestMultiThreadedClientSession", "ten shared read pairs with a live TGS renewal in progress");

        await client.DisposeAsync();
        var attempts = observer.Attempts;
        var renewals = observer.Completed;
        await Task.Delay(configuration.Defaults.TicketLifetime, token);
        if (observer.Attempts != attempts || observer.Completed != renewals)
            throw new InvalidOperationException("The disposed client continued renewing its TGT.");
        if (client.TryValidateConfiguration(out var error) || error != "client has neither a keytab nor a password set and no session")
            throw new InvalidOperationException("The disposed client still reported a configured identity.");
        ClientInteropTests.Passed("TestClient_Destroy", "live client reported unconfigured and stopped TGT renewal after disposal");

        async Task ReadSessionAsync()
        {
            var ticket = await client.GetTicketGrantingTicketAsync(token);
            var times = client.GetSessionTimes(realm);
            if (ticket.Realm != realm || ticket.Service.ToString() != $"krbtgt/{realm}" ||
                times is not { Realm: realm } || times.EndTime <= DateTimeOffset.UtcNow || times.RenewUntil is null)
                throw new InvalidOperationException("A concurrent TGT lookup returned an invalid session.");
        }
    }

    internal static async Task CompareLiveLogsAsync(string username, string realm, string password, string spn,
        KerberosConfiguration configuration, KerberosService acceptor, string oracle)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var messages = new List<string>();
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration,
            new KerberosClientOptions { AutoRenewTickets = false, Logger = messages.Add });
        await client.LoginAsync(deadline.Token);
        await client.AffirmLoginAsync(deadline.Token);
        if (await client.GetCachedTicketAsync(spn, deadline.Token) is not null)
            throw new InvalidOperationException("Unexpected cache entry before service ticket exchange.");
        var context = await client.CreateSpnegoTokenAsync(spn, cancellationToken: deadline.Token);
        if (acceptor.Accept(context.Token).Username != username)
            throw new InvalidOperationException("The service rejected the client logging fixture identity.");
        var reused = await client.GetServiceTicketAsync(spn, deadline.Token);
        var endTimes = new Queue<DateTimeOffset>([client.GetSessionTimes(realm)!.EndTime, reused.EndTime]);
        await client.DisposeAsync();

        var reference = await File.ReadAllTextAsync(oracle, deadline.Token);
        var expected = Regex.Replace(reference,
            @"(?<=\(EndTime: )[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?= \+0000 UTC\))",
            _ => endTimes.Dequeue().UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
        if (endTimes.Count != 0 || string.Concat(messages) != expected)
            throw new InvalidOperationException($"Live client log differs from pinned gokrb5.\n{string.Concat(messages)}");
        Console.WriteLine("Kerberos live client logs matched pinned gokrb5.");
    }

    internal static async Task RenewAsync(string username, string realm, string password, KerberosConfiguration configuration)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        configuration = configuration with
        {
            Defaults = configuration.Defaults with { TicketLifetime = TimeSpan.FromMinutes(2) },
        };
        var clock = new ManualClock();
        var observer = new RecordingTransport(new KdcTransport(configuration));
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration,
            new KerberosClientOptions { Transport = observer, TimeProvider = clock });
        await client.LoginAsync(deadline.Token);
        var originalEnd = client.GetSessionTimes(realm)!.EndTime;
        var initialRequests = observer.RequestCount;
        observer.WatchNext = true;
        clock.FireScheduledTimer();
        await observer.NextRequest.Task.WaitAsync(deadline.Token);
        await client.AffirmLoginAsync(deadline.Token);
        if (observer.RequestCount <= initialRequests || clock.NextDue <= TimeSpan.Zero ||
            client.GetSessionTimes(realm)!.EndTime <= originalEnd)
            throw new InvalidOperationException("Ticket refresh did not complete and schedule the next refresh.");
    }

    private sealed class BlockingTransport : IKdcTransport
    {
        public TaskCompletionSource Entered { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Cancelled { get; private set; }

        public async ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            Entered.TrySetResult();
            try { await Task.Delay(Timeout.Infinite, cancellationToken); }
            catch (OperationCanceledException)
            {
                Cancelled = true;
                throw;
            }
            throw new InvalidOperationException("The fixture transport should never produce a reply.");
        }
    }

    private sealed class RecordingTransport : IKdcTransport
    {
        private readonly IKdcTransport _transport;

        private int _requestCount;
        public int RequestCount => Volatile.Read(ref _requestCount);
        public bool WatchNext { get; set; }
        public TaskCompletionSource NextRequest { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public RecordingTransport(IKdcTransport transport)
        {
            _transport = transport;
        }

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requestCount);
            if (WatchNext)
                NextRequest.TrySetResult();
            return _transport.ExchangeAsync(realm, request, cancellationToken);
        }
    }

    private sealed class RenewalTransport : IKdcTransport
    {
        private readonly IKdcTransport _transport;

        private int _attempts;
        private int _completed;
        public int Attempts => Volatile.Read(ref _attempts);
        public int Completed => Volatile.Read(ref _completed);
        public TaskCompletionSource Started { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Resume { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public RenewalTransport(IKdcTransport transport)
        {
            _transport = transport;
        }

        public async ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            var message = KdcRequest.Decode(request);
            if (!message.Body.Options.IsSet(KerberosIana.FlagIndex.Renew))
                return await _transport.ExchangeAsync(realm, request, cancellationToken);

            Interlocked.Increment(ref _attempts);
            Started.TrySetResult();
            await Resume.Task.WaitAsync(cancellationToken);
            var result = await _transport.ExchangeAsync(realm, request, cancellationToken);
            Interlocked.Increment(ref _completed);
            return result;
        }
    }

    private sealed class CountingClock : TimeProvider
    {
        private int _created;
        public int Created => Volatile.Read(ref _created);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Interlocked.Increment(ref _created);
            return System.CreateTimer(callback, state, dueTime, period);
        }
    }

    internal sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset _time;
        private ManualTimer? _timer;

        public TimeSpan NextDue => _timer?.Due ?? Timeout.InfiniteTimeSpan;

        public ManualClock(DateTimeOffset? initialTime = null)
        {
            _time = initialTime ?? DateTimeOffset.UtcNow;
        }
        public override DateTimeOffset GetUtcNow() => _time;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            _timer = new ManualTimer(callback, state, dueTime);
            return _timer;
        }

        public void FireScheduledTimer()
        {
            if (_timer is null || _timer.Due <= TimeSpan.Zero)
                throw new InvalidOperationException("No Kerberos refresh is scheduled.");
            _time += _timer.Due;
            _timer.Fire();
        }

        private sealed class ManualTimer : ITimer
        {
            private readonly TimerCallback _callback;
            private readonly object? _state;
            private bool _disposed;

            public TimeSpan Due { get; private set; }

            public ManualTimer(TimerCallback callback, object? state, TimeSpan due)
            {
                _callback = callback;
                _state = state;
                Due = due;
            }

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                if (_disposed)
                    return false;
                Due = dueTime;
                return true;
            }

            public void Fire()
            {
                Due = Timeout.InfiniteTimeSpan;
                _callback(_state);
            }

            public void Dispose() => _disposed = true;

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }
}
