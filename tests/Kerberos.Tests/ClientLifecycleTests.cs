using Smb.Kerberos;

internal static class ClientLifecycleTests
{
    internal static async Task CrossRealmAsync(string homeKdc, string resourceKdc, string keytab, string serviceKeytab)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        KerberosConfiguration config = KerberosConfiguration.Parse($$"""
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
        KerberosServiceTicket ticket = await client.GetServiceTicketAsync(service, deadline.Token);
        if (ticket.Ticket.Service.ToString() != service || ticket.Ticket.Realm != "RESDOM.GOKRB5" ||
            ticket.SessionKey.Type != EncryptionType.Aes256CtsHmacSha1)
            throw new InvalidOperationException("Unexpected trusted-realm service ticket.");
        KerberosClientContext token = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
        KerberosAcceptance accepted = new KerberosService(Keytab.Load(serviceKeytab)).Accept(token.Token);
        if (accepted.Username != "testuser1" || accepted.Realm != "TEST.GOKRB5" ||
            !accepted.SessionKey.AsSpan().SequenceEqual(token.SessionKey.Value))
            throw new InvalidOperationException("Trusted-realm initiator and acceptor disagreed.");
    }

    internal static async Task ShortTicketAsync(string endpoint, string keytab, string serviceKeytab)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        KerberosConfiguration config = KerberosConfiguration.Parse($$"""
            [libdefaults]
            default_realm = TEST.GOKRB5
            udp_preference_limit = 1
            preferred_preauth_types = 16
            [realms]
            TEST.GOKRB5 = {
                kdc = {{endpoint}}
            }
            """);
        const string realm = "TEST.GOKRB5";
        const string service = "HTTP/host.test.gokrb5";
        await using var client = KerberosClient.WithKeytab("testuser2", realm, Keytab.Load(keytab), config);
        await client.LoginAsync(deadline.Token);
        DateTimeOffset end = client.GetSessionTimes(realm)!.EndTime;
        KerberosService serviceAcceptor = new(Keytab.Load(serviceKeytab));

        for (int cycle = 0; cycle < 2; cycle++)
        {
            DateTimeOffset newEnd;
            do
            {
                await Task.Delay(TimeSpan.FromMilliseconds(250), deadline.Token);
                newEnd = client.GetSessionTimes(realm)!.EndTime;
                if (newEnd <= DateTimeOffset.UtcNow)
                    throw new InvalidOperationException("A short ticket-granting ticket expired before refresh.");
            }
            while (newEnd <= end);
            end = newEnd;

            KerberosClientContext token = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
            KerberosAcceptance accepted = serviceAcceptor.Accept(token.Token);
            if (accepted.Username != "testuser2" || !accepted.SessionKey.AsSpan().SequenceEqual(token.SessionKey.Value))
                throw new InvalidOperationException("The automatically renewed client failed a service exchange.");
        }
    }

    internal static async Task CancellationAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var transport = new BlockingTransport();
        var configuration = new KerberosConfiguration();
        await using var client = KerberosClient.WithPassword("fixture", "TEST", "unusable", configuration,
            new() { Transport = transport });
        Task login = client.LoginAsync();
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
    }

    internal static async Task RenewAsync(string username, string realm, string password, KerberosConfiguration configuration)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        configuration = configuration with
        {
            Defaults = configuration.Defaults with { TicketLifetime = TimeSpan.FromMinutes(2) }
        };
        var clock = new ManualClock();
        var observer = new RecordingTransport(new KdcTransport(configuration));
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration,
            new() { Transport = observer, TimeProvider = clock });
        await client.LoginAsync(deadline.Token);
        DateTimeOffset originalEnd = client.GetSessionTimes(realm)!.EndTime;
        int initialRequests = observer.RequestCount;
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
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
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

    private sealed class RecordingTransport(IKdcTransport transport) : IKdcTransport
    {
        private int requestCount;
        public int RequestCount => Volatile.Read(ref requestCount);
        public bool WatchNext { get; set; }
        public TaskCompletionSource NextRequest { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref requestCount);
            if (WatchNext)
                NextRequest.TrySetResult();
            return transport.ExchangeAsync(realm, request, cancellationToken);
        }
    }

    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset time = DateTimeOffset.UtcNow;
        private ManualTimer? timer;

        public TimeSpan NextDue => timer?.Due ?? Timeout.InfiniteTimeSpan;
        public override DateTimeOffset GetUtcNow() => time;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            timer = new ManualTimer(callback, state, dueTime);
            return timer;
        }

        public void FireScheduledTimer()
        {
            if (timer is null || timer.Due <= TimeSpan.Zero)
                throw new InvalidOperationException("No Kerberos refresh is scheduled.");
            time += timer.Due;
            timer.Fire();
        }

        private sealed class ManualTimer(TimerCallback callback, object? state, TimeSpan due) : ITimer
        {
            public TimeSpan Due { get; private set; } = due;
            private bool disposed;

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                if (disposed)
                    return false;
                Due = dueTime;
                return true;
            }

            public void Fire()
            {
                Due = Timeout.InfiniteTimeSpan;
                callback(state);
            }

            public void Dispose() => disposed = true;

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }
}
