using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Smb.Kerberos;

public static class DnsDiscoveryTests
{
    [Fact]
    public static async Task DiscoversKdcAndPasswordEndpointsAsync()
    {
        await VerifyRawHostLookupsAsync();

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var endpoint = (IPEndPoint)udp.Client.LocalEndPoint!;
        using var listener = new TcpListener(endpoint);
        listener.Start();

        var config = new KerberosConfiguration { Defaults = new KerberosLibraryDefaults { DefaultRealm = "SMB.TEST", DnsLookupKdc = true }, DnsResolvers = [new KerberosEndpoint(endpoint.Address.ToString(), endpoint.Port)], };

        var responder = RespondToKdcQueryAsync(udp, listener, deadline.Token);
        var kdc = await config.GetKdcEndpointsAsync(null, tcp: true, deadline.Token);
        if (!kdc.SequenceEqual(new[] { new KerberosEndpoint("first.smb.test", 88), new KerberosEndpoint("second.smb.test", 1088) }))
            throw new InvalidOperationException("Kerberos DNS discovery returned unexpected SRV order.");

        await responder;

        await VerifyPasswordLookupAsync(config, udp, "EMPTY.SMB.TEST", 0, null, "no usable SRV records", deadline.Token);
        await VerifyPasswordLookupAsync(config, udp, "MISSING.SMB.TEST", 3, null, "DNS name does not exist", deadline.Token);
        await VerifyPasswordLookupAsync(config, udp, "FOUND.SMB.TEST", 0, new KerberosEndpoint("password.smb.test", 1464), null, deadline.Token);
        await VerifyPasswordLookupAsync(config, udp, "ERROR.SMB.TEST", 2, null, "DNS service lookup returned error 2", deadline.Token);

        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        var pending = config.GetPasswordEndpointsAsync("CANCEL.SMB.TEST", tcp: false, cancelled.Token).AsTask();
        var query = await udp.ReceiveAsync(deadline.Token);
        if (!query.Buffer.AsSpan(12).StartsWith(WireName("_kpasswd._udp.CANCEL.SMB.TEST")))
            throw new InvalidOperationException("Unexpected query before Kerberos password discovery cancellation.");

        await cancelled.CancelAsync();
        try
        {
            await pending;
            throw new InvalidOperationException("Kerberos password discovery ignored cancellation.");
        }
        catch (OperationCanceledException) when (!deadline.IsCancellationRequested)
        {
        }
    }

    internal static async Task VerifyUpstreamKdcAsync(KerberosConfiguration precedence, KerberosConfiguration config)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var resolver = (IPEndPoint)udp.Client.LocalEndPoint!;
        KerberosEndpoint[] resolvers = [new KerberosEndpoint(resolver.Address.ToString(), resolver.Port)];
        precedence = precedence with { DnsResolvers = resolvers };

        var configured = await precedence.GetKdcEndpointsAsync("TEST.GOKRB5", tcp: false, deadline.Token);
        if (configured.Single() != new KerberosEndpoint("kdc2b.test.gokrb5", 88))
            throw new InvalidOperationException("The configured upstream KDC did not take precedence over DNS.");

        config = config with { Defaults = config.Defaults with { DnsLookupKdc = true }, Realms = [], DnsResolvers = resolvers, };

        string[] hosts = ["kdc.test.gokrb5", "kdc1a.test.gokrb5", "kdc2a.test.gokrb5", "kdc1b.test.gokrb5", "kdc2b.test.gokrb5"];

        var pending = config.GetKdcEndpointsAsync(config.Defaults.DefaultRealm, tcp: true, deadline.Token).AsTask();
        var query = await udp.ReceiveAsync(deadline.Token);
        byte[] question = [.. WireName("_kerberos._tcp.TEST.GOKRB5"), 0, 33, 0, 1];
        if (!query.Buffer.AsSpan(12).SequenceEqual(question))
            throw new InvalidOperationException("Unexpected query for the upstream KDC SRV records.");

        var answers = hosts.Select((host, index) => Answer(host, 88, (ushort)((index + 1) / 2))).ToArray();
        await udp.SendAsync(Reply(query.Buffer, 0, answers), query.RemoteEndPoint, deadline.Token);

        var endpoints = await pending;
        if (endpoints.Count != hosts.Length || !endpoints.ToHashSet().SetEquals(hosts.Select(host => new KerberosEndpoint(host, 88))))
            throw new InvalidOperationException($"Unexpected upstream KDC SRV results: {string.Join(", ", endpoints)}.");
    }

    internal static async Task WithKdcRecordsAsync(string realm, bool tcp, KerberosEndpoint[] endpoints, Func<KerberosEndpoint, Task> test, CancellationToken token)
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var local = (IPEndPoint)udp.Client.LocalEndPoint!;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var responder = RespondAsync();

        try
        {
            await test(new KerberosEndpoint(local.Address.ToString(), local.Port));
        }
        finally
        {
            await stop.CancelAsync();
            await responder;
        }

        async Task RespondAsync()
        {
            var question = WireName($"_kerberos._{(tcp ? "tcp" : "udp")}.{realm}");
            var answers = endpoints.Select((endpoint, index) => Answer(endpoint.Host, (ushort)endpoint.Port, (ushort)index)).ToArray();

            try
            {
                while (!stop.IsCancellationRequested)
                {
                    var query = await udp.ReceiveAsync(stop.Token);
                    if (!query.Buffer.AsSpan(12).StartsWith(question))
                        throw new InvalidOperationException("The client used an unexpected KDC SRV query.");

                    await udp.SendAsync(Reply(query.Buffer, 0, answers), query.RemoteEndPoint, stop.Token);
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
            }
        }
    }

    internal static byte[] Answer(string target, ushort port, ushort priority)
    {
        var wire = target.Length == 0 ? [0] : WireName(target);
        var header = new byte[18];
        header[0] = 0xC0;
        header[1] = 0x0C;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2), 33);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), 1);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(10), (ushort)(6 + wire.Length));
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(12), priority);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(16), port);
        return [.. header, .. wire];
    }

    internal static byte[] WireName(string hostname)
    {
        using var result = new MemoryStream();
        foreach (var label in hostname.Split('.'))
        {
            result.WriteByte((byte)label.Length);
            result.Write(Encoding.ASCII.GetBytes(label));
        }

        result.WriteByte(0);
        return result.ToArray();
    }

    private static async Task VerifyRawHostLookupsAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var resolver = (IPEndPoint)udp.Client.LocalEndPoint!;
        var configuration = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults { DefaultRealm = "DNS.TEST.", DnsLookupKdc = true },
            DnsResolvers = [new KerberosEndpoint(resolver.Address.ToString(), resolver.Port)],
            Realms =
            [
                new KerberosRealmConfiguration("DNS.TEST.") { Kdcs = ["ignored.test:kerberos"], PasswordServers = ["ignored.test:kpasswd"] },
                new KerberosRealmConfiguration("DNS.TEST."),
                new KerberosRealmConfiguration("CONFIGURED.TEST") { Kdcs = ["Configured.Test.:kerberos"] },
            ],
        };

        var configured = await configuration.GetKdcHostsAsync("CONFIGURED.TEST", tcp: false, deadline.Token);
        if (!configured.SequenceEqual(["Configured.Test.:kerberos"]))
            throw new InvalidOperationException("Configured KDC strings should take precedence over DNS.");

        var kdc = configuration.GetKdcHostsAsync(null, tcp: true, deadline.Token).AsTask();
        await SendReplyAsync("_kerberos._tcp.DNS.TEST", 0, Answer("Second.Kdc.Test", 1088, 20), Answer("First.Kdc.Test", 88, 10));
        if (!(await kdc).SequenceEqual(["First.Kdc.Test:88", "Second.Kdc.Test:1088"]))
            throw new InvalidOperationException("Unexpected KDC SRV string spelling or priority order.");

        var password = configuration.GetPasswordHostsAsync("DNS.TEST.", tcp: false, deadline.Token).AsTask();
        await SendReplyAsync("_kpasswd._udp.DNS.TEST", 0, Answer("Second.Password.Test", 1464, 20), Answer("First.Password.Test", 464, 10));
        if (!(await password).SequenceEqual(["First.Password.Test:464", "Second.Password.Test:1464"]))
            throw new InvalidOperationException("Unexpected password SRV string spelling or priority order.");

        var root = configuration.GetPasswordHostsAsync("", tcp: true, deadline.Token).AsTask();
        await SendReplyAsync("_kpasswd._tcp", 0, Answer("", 0, 0));
        if (!(await root).SequenceEqual([":0"]))
            throw new InvalidOperationException("Unexpected formatting of the root SRV target.");

        var empty = configuration.GetKdcHostsAsync("EMPTY.DNS.TEST.", tcp: false, deadline.Token).AsTask();
        await SendReplyAsync("_kerberos._udp.EMPTY.DNS.TEST", 0);
        await CheckFailureAsync(empty, "DNS SRV lookup failed for kerberos in realm EMPTY.DNS.TEST.: the reply contains no usable SRV records.");

        var emptyPassword = configuration.GetPasswordHostsAsync("DNS.TEST.", tcp: false, deadline.Token).AsTask();
        await SendReplyAsync("_kpasswd._udp.DNS.TEST", 0);
        await CheckFailureAsync(emptyPassword, "DNS SRV lookup failed for kpasswd in realm DNS.TEST.: the reply contains no usable SRV records.");

        var missing = configuration.GetPasswordHostsAsync("DNS.TEST.", tcp: true, deadline.Token).AsTask();
        await SendReplyAsync("_kpasswd._tcp.DNS.TEST", 3);
        await CheckFailureAsync(missing, "DNS SRV lookup failed for kpasswd in realm DNS.TEST.: the DNS name does not exist.");

        async Task SendReplyAsync(string name, byte code, params byte[][] answers)
        {
            var query = await udp.ReceiveAsync(deadline.Token);
            byte[] question = [.. WireName(name), 0, 33, 0, 1];
            if (!query.Buffer.AsSpan(12).SequenceEqual(question))
                throw new InvalidOperationException($"Unexpected DNS question for {name}.");

            await udp.SendAsync(Reply(query.Buffer, code, answers), query.RemoteEndPoint, deadline.Token);
        }

        static async Task CheckFailureAsync(Task<IReadOnlyList<string>> lookup, string message)
        {
            try
            {
                await lookup;
            }
            catch (KerberosException exception) when (exception.Code == KerberosErrorCode.Generic && exception.Message == message)
            {
                return;
            }

            throw new InvalidOperationException($"Expected DNS discovery failure '{message}'.");
        }
    }

    private static async Task VerifyPasswordLookupAsync(
        KerberosConfiguration config,
        UdpClient udp,
        string realm,
        byte responseCode,
        KerberosEndpoint? expectedEndpoint,
        string? expectedError,
        CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var responder = RespondToPasswordQueryAsync(udp, realm, responseCode, expectedEndpoint, stop.Token);

        try
        {
            var endpoints = await config.GetPasswordEndpointsAsync(realm + ".", tcp: false, cancellationToken);
            if (expectedEndpoint is null || endpoints.Count != 1 || endpoints[0] != expectedEndpoint)
                throw new InvalidOperationException($"Unexpected Kerberos password endpoints for {realm}.");
        }
        catch (KerberosException ex) when (expectedError is not null && ex.Code == KerberosErrorCode.Generic && ex.Message.Contains("lookup failed for kpasswd", StringComparison.Ordinal) &&
            (ex.InnerException ?? ex).Message.Contains(expectedError, StringComparison.Ordinal))
        {
        }
        finally
        {
            await stop.CancelAsync();
            await responder;
        }
    }

    private static async Task RespondToPasswordQueryAsync(UdpClient udp, string realm, byte responseCode, KerberosEndpoint? endpoint, CancellationToken cancellationToken)
    {
        var query = await udp.ReceiveAsync(cancellationToken);
        if (!query.Buffer.AsSpan(12).StartsWith(WireName($"_kpasswd._udp.{realm}")))
            throw new InvalidOperationException("Unexpected Kerberos password query name.");

        byte[][] answers = endpoint is null ? [] : [Answer(endpoint.Host, (ushort)endpoint.Port, 0)];
        await udp.SendAsync(Reply(query.Buffer, responseCode, answers), query.RemoteEndPoint, cancellationToken);

        try
        {
            var extra = await udp.ReceiveAsync(cancellationToken);
            if (extra.Buffer.AsSpan(12).StartsWith(WireName($"_kerberos-adm._udp.{realm}")))
                await udp.SendAsync(Reply(extra.Buffer, 0, [Answer("admin.smb.test", 464, 0)]), extra.RemoteEndPoint, cancellationToken);

            throw new InvalidOperationException($"Kerberos password discovery sent an extra query for {realm}.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private static async Task RespondToKdcQueryAsync(UdpClient udp, TcpListener listener, CancellationToken cancellationToken)
    {
        var query = await udp.ReceiveAsync(cancellationToken);
        if (!query.Buffer.AsSpan(12).StartsWith(WireName("_kerberos._tcp.SMB.TEST")))
            throw new InvalidOperationException("Unexpected Kerberos KDC query name.");

        var truncated = Reply(query.Buffer, 0, []);
        truncated[2] |= 2;
        await udp.SendAsync(truncated, query.RemoteEndPoint, cancellationToken);

        using var tcp = await listener.AcceptTcpClientAsync(cancellationToken);
        tcp.NoDelay = true;

        var stream = tcp.GetStream();
        var prefix = new byte[2];
        await stream.ReadExactlyAsync(prefix, cancellationToken);

        var tcpQuery = new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];
        await stream.ReadExactlyAsync(tcpQuery, cancellationToken);
        if (!tcpQuery.AsSpan().SequenceEqual(query.Buffer))
            throw new InvalidOperationException("Unexpected TCP fallback query.");

        var reply = Reply(query.Buffer, 0, [Answer("second.smb.test", 1088, 11), Answer("first.smb.test", 88, 10)]);
        BinaryPrimitives.WriteUInt16BigEndian(prefix, (ushort)reply.Length);
        await stream.WriteAsync(prefix.AsMemory(0, 1), cancellationToken);
        await Task.Delay(15, cancellationToken);
        await stream.WriteAsync(prefix.AsMemory(1), cancellationToken);
        await stream.WriteAsync(reply, cancellationToken);
    }

    private static byte[] Reply(byte[] query, byte responseCode, byte[][] answers)
    {
        byte[] reply = [.. query, .. answers.SelectMany(answer => answer)];
        reply[2] = 0x81;
        reply[3] = (byte)(0x80 | responseCode);
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(6), (ushort)answers.Length);
        return reply;
    }
}
