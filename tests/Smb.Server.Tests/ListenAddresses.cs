using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;

internal static class ListenAddresses
{
    public static async Task RunAsync()
    {
        await CheckResolutionAsync();
        await CheckLoopbackAsync(null, IPAddress.Loopback);
        await CheckLoopbackAsync("127.0.0.1:", IPAddress.Loopback);
        if (OperatingSystem.IsWindows())
        {
            foreach (var address in new[] { "127.1:0", "127.0.1:0", "2130706433:0", "0x7f000001:0",
                "0177.0.0.1:0", "127.0.0.01:0", "0x7f.0.0.1:0", "[127.1]:0" })
                await ThrowsAsync<FormatException>(() => TcpListenAddress.ResolveAsync(address).AsTask());
        }
        else
            await CheckLoopbackAsync("127.1:0", IPAddress.Loopback);
        await CheckLoopbackAsync("[localhost]:+0");
        await CheckLoopbackAsync("[::ffff:127.0.0.1]:0", IPAddress.Loopback);
        if (Socket.OSSupportsIPv6)
            await CheckLoopbackAsync("[::1]:0", IPAddress.IPv6Loopback);
        await CheckStartupCancellationAsync();
        await CheckBindFailureAsync(useAddress: true);
        await CheckBindFailureAsync(useAddress: false);
    }

    private static async Task CheckResolutionAsync()
    {
        var wildcard = Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any;
        var defaults = new SmbServerOptions
        {
            Authentication = GuestAuthentication.CreateFactory(),
            Shares = [new DiskShare("share", new PipeBackend())],
        };
        Check(defaults.Address is null && defaults.EndPoint.Equals(new IPEndPoint(wildcard, 445)));
        Check(defaults.Log is null && defaults.Logger is null);
        foreach (var address in new[] { "", ":", ":0", "[]:", "0.0.0.0:0", "[::]:0", "[::ffff:0.0.0.0]:0" })
            await CheckResolutionAsync(address, wildcard, 0);
        await CheckResolutionAsync(":445", wildcard, 445);
        await CheckResolutionAsync("[127.0.0.1]:000", IPAddress.Loopback, 0);
        await CheckResolutionAsync("127.0.0.1:-0", IPAddress.Loopback, 0);
        await CheckResolutionAsync("127.0.0.1:+", IPAddress.Loopback, 0);
        await CheckResolutionAsync("127.0.0.1:65535", IPAddress.Loopback, 65535);
        await CheckResolutionAsync("127.0.0.1:HTTP", IPAddress.Loopback, 80);
        if (OperatingSystem.IsLinux())
        {
            await CheckResolutionAsync("127.0.0.1: 0", IPAddress.Loopback, 0);
            await CheckResolutionAsync("127.0.0.1:\t+1445", IPAddress.Loopback, 1445);
            if (File.Exists("/etc/services"))
            {
                var services = File.ReadAllLines("/etc/services");
                if (services.Any(line => line.StartsWith("microsoft-ds\t", StringComparison.Ordinal) && line.Contains("445/tcp")))
                    await CheckResolutionAsync("127.0.0.1:Microsoft-DS", IPAddress.Loopback, 445);
                if (services.Any(line => line.StartsWith("http\t", StringComparison.Ordinal) && line.Contains("80/tcp\t\twww\t")))
                    await CheckResolutionAsync("127.0.0.1:WWW", IPAddress.Loopback, 80);
            }
        }
        else
        {
            await ThrowsAsync<FormatException>(() => TcpListenAddress.ResolveAsync("localhost: 0").AsTask());
        }
        await CheckResolutionAsync("[::1%1]:0", new IPAddress(IPAddress.IPv6Loopback.GetAddressBytes(), 1), 0);
        await CheckResolutionAsync("[::1%smb-no-such-interface]:0", IPAddress.IPv6Loopback, 0);
        var loopback = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(network =>
            network.NetworkInterfaceType == NetworkInterfaceType.Loopback && network.Supports(NetworkInterfaceComponent.IPv6));
        if (loopback?.GetIPProperties().GetIPv6Properties() is { } properties)
            await CheckResolutionAsync($"[::1%{loopback.Name}]:0", new IPAddress(IPAddress.IPv6Loopback.GetAddressBytes(), properties.Index), 0);

        foreach (var address in new[]
        {
            "localhost", "127.0.0.1", "[::1]", "::1:0", "[::1:0", "[[::1]]:0", "[::1]extra:0", "localhost:0]",
            "127.0.0.1%lo:0", "[::1%]:0", "localhost:-1", "localhost:65536", "localhost:99999999999999",
            "localhost:0 ", "localhost: 65536", "localhost: +", "localhost:smb-unknown-tcp-service",
            "0:0", "0x0:0", "localhost:0\0",
        })
            await ThrowsAsync<FormatException>(() => TcpListenAddress.ResolveAsync(address).AsTask());

        var canceled = new CancellationToken(canceled: true);
        await using var invalidAddress = new SmbServer(Options("127.0.0.1"));
        await ThrowsAsync<FormatException>(() => invalidAddress.ListenAndServeAsync(canceled));
        Check(invalidAddress.LocalEndPoint is null);

        await using var unknownHost = new SmbServer(Options("smb-listener-test.invalid:0"));
        await ThrowsAsync<SocketException>(() => unknownHost.ListenAndServeAsync(canceled));
        Check(unknownHost.LocalEndPoint is null);
        await ThrowsAsync<SocketException>(() => unknownHost.ListenAndServeAsync());
    }

    private static async Task CheckResolutionAsync(string address, IPAddress expected, int port)
    {
        var endpoint = await TcpListenAddress.ResolveAsync(address);
        Check(endpoint.Equals(new IPEndPoint(expected, port)));
    }

    private static async Task CheckLoopbackAsync(string? address, IPAddress? expected = null)
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = new SmbServer(Options(address, _ => started.TrySetResult()));
        var canceled = new CancellationToken(canceled: true);
        Check(server.LocalEndPoint is null);
        await server.ListenAndServeAsync(canceled);
        Check(server.LocalEndPoint is null && started.Task.IsCompletedSuccessfully);
        started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        for (var run = 0; run < 2; run++)
        {
            using var stop = new CancellationTokenSource();
            var listening = server.ListenAndServeAsync(stop.Token);
            await ThrowsAsync<InvalidOperationException>(() => server.ListenAndServeAsync());
            await ThrowsAsync<InvalidOperationException>(() => server.ListenAndServeAsync(canceled));
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var endpoint = server.LocalEndPoint ?? throw new InvalidOperationException($"No listener for '{address}'.");
            Check(endpoint.Port > 0 && IPAddress.IsLoopback(endpoint.Address));
            Check(expected is null || endpoint.Address.Equals(expected));
            using (var client = new TcpClient(endpoint.AddressFamily))
                await client.ConnectAsync(endpoint.Address, endpoint.Port);

            if (run == 0)
            {
                server.Shutdown();
                await ThrowsAsync<IOException>(() => listening);
            }
            else
            {
                await stop.CancelAsync();
                await listening;
            }
            Check(server.LocalEndPoint is null);
            started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    private static async Task CheckBindFailureAsync(bool useAddress)
    {
        using var reserved = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        reserved.Start();
        var endpoint = (IPEndPoint)reserved.LocalEndpoint;
        await using var server = new SmbServer(useAddress
            ? Options(endpoint.ToString())
            : Options(null, endPoint: endpoint));
        var canceled = new CancellationToken(canceled: true);
        await ThrowsAsync<SocketException>(() => server.ListenAndServeAsync());
        Check(server.LocalEndPoint is null);
        await ThrowsAsync<SocketException>(() => server.ListenAndServeAsync(canceled));
        Check(server.LocalEndPoint is null);
        reserved.Stop();

        await server.ListenAndServeAsync(canceled);
        Check(server.LocalEndPoint is null);

        var listening = server.ListenAndServeAsync();
        Check(server.LocalEndPoint?.Equals(endpoint) == true);
        await server.DisposeAsync();
        await listening;
        Check(server.LocalEndPoint is null);
    }

    private static async Task CheckStartupCancellationAsync()
    {
        await using var server = new SmbServer(Options("localhost:0"));
        using var stop = new CancellationTokenSource();
        var listening = server.ListenAndServeAsync(stop.Token);
        await stop.CancelAsync();
        await listening;
        Check(server.LocalEndPoint is null);

        var restarted = server.ListenAndServeAsync();
        await server.DisposeAsync();
        await restarted;
        Check(server.LocalEndPoint is null);
    }

    private static SmbServerOptions Options(string? address, Action<string>? log = null, IPEndPoint? endPoint = null) =>
        new SmbServerOptions
    {
        Address = address,
        EndPoint = endPoint ?? new IPEndPoint(address is null ? IPAddress.Loopback : IPAddress.Parse("127.0.0.2"), 0),
        Authentication = GuestAuthentication.CreateFactory(),
        Shares = [new DiskShare("share", new PipeBackend())],
        Log = log,
    };

    private static async Task ThrowsAsync<TException>(Func<Task> action) where TException : Exception
    {
        try
        {
            await action();
        }
        catch (TException)
        {
            return;
        }
        throw new InvalidOperationException($"Expected {typeof(TException).Name}.");
    }

    private static void Check(bool condition, [CallerArgumentExpression(nameof(condition))] string? expression = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Assertion failed ({expression}).");
    }
}
