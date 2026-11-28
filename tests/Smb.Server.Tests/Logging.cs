using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;

internal static class Logging
{
    internal static async Task RunAsync()
    {
        var previousOut = Console.Out;
        var previousError = Console.Error;
        await using var stdout = new StringWriter();
        await using var stderr = new StringWriter();
        Console.SetOut(stdout);
        Console.SetError(stderr);
        try
        {
            var address = await StartAndStopAsync();
            const int timestampLength = 19;
            var line = stderr.ToString();
            Check(line.Length > timestampLength &&
                DateTime.TryParseExact(line[..timestampLength], "yyyy/MM/dd HH:mm:ss", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out _) &&
                line[timestampLength..] == $" INFO smb server listening addr={address}{Environment.NewLine}");
            stderr.GetStringBuilder().Clear();

            var messages = new List<string>();
            address = await StartAndStopAsync(log: messages.Add);
            Check(messages.SequenceEqual([$"SMB server listening on {address}"]));

            using var collector = new Collector();
            var logger = new TraceSource("Smb.Server.Tests.Listener");
            logger.Listeners.Clear();
            logger.Listeners.Add(collector);
            logger.Switch.Level = SourceLevels.Off;
            await StartAndStopAsync(logger);
            Check(collector.Events.IsEmpty);

            logger.Switch.Level = SourceLevels.Verbose;
            address = await StartAndStopAsync(logger);
            var events = collector.Events.ToArray();
            Check(events.Length == 2);
            Check(events[0] == (TraceEventType.Information, 1, new SmbServerLogEvent("smb server listening", address.ToString())));
            Check(events[1] is (TraceEventType.Verbose, 2, { Message: "read error", Address: null, Error: EndOfStreamException }));
            logger.Close();

            await CheckStructuredDiagnosticsAsync();
            Check(stdout.GetStringBuilder().Length == 0 && stderr.GetStringBuilder().Length == 0);
        }
        finally
        {
            Console.SetOut(previousOut);
            Console.SetError(previousError);
        }
    }

    private static async Task<IPEndPoint> StartAndStopAsync(TraceSource? logger = null, Action<string>? log = null)
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var server = CreateServer(logger, log);
        var listening = server.ListenAndServeAsync(stop.Token);
        var address = server.LocalEndPoint!;
        Check(address.Address.Equals(IPAddress.Loopback) && address.Port > 0);
        await SendAndDisconnectAsync(address, [], stop.Token);
        await stop.CancelAsync();
        await listening;
        Check(server.LocalEndPoint is null);
        var listener = new TcpListener(address);
        listener.Start();
        listener.Stop();
        return address;
    }

    private static SmbServer CreateServer(TraceSource? logger, Action<string>? log) =>
        new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Authentication = GuestAuthentication.CreateFactory(),
            Shares = [new DiskShare("share", new PipeBackend())],
            Log = log,
            Logger = logger,
        });

    private static async Task CheckStructuredDiagnosticsAsync()
    {
        foreach (var level in new[] { SourceLevels.Off, SourceLevels.Information, SourceLevels.Verbose })
        {
            using var collector = new Collector();
            var logger = new TraceSource("Smb.Server.Tests", level);
            logger.Switch.Level = level;
            logger.Listeners.Clear();
            logger.Listeners.Add(collector);
            var legacy = Channel.CreateUnbounded<string>();
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await using var server = CreateServer(logger, message => legacy.Writer.TryWrite(message));

            var listening = server.ListenAndServeAsync(stop.Token);
            var address = server.LocalEndPoint!;
            await ExpectLogAsync($"SMB server listening on {address}");
            var malformed = new byte[4 + WireConstants.HeaderSize];
            malformed[3] = WireConstants.HeaderSize;
            await SendAndDisconnectAsync(address, malformed, stop.Token);
            await SendAndDisconnectAsync(address, new byte[] { 0, 0, 0, 4, 0xfd, (byte)'S', (byte)'M', (byte)'B' }, stop.Token);
            // The client can receive EOF before ServeAsync invokes the close callback.
            await ExpectLogAsync("SMB connection closed (InvalidDataException)");
            await SendAndDisconnectAsync(address, new byte[] { 0, 0 }, stop.Token);
            await ExpectLogAsync("SMB connection closed (EndOfStreamException)");

            await stop.CancelAsync();
            await listening;
            Check(!legacy.Reader.TryRead(out _));
            var events = collector.Events.ToArray();
            Check(events.Length == (level == SourceLevels.Verbose ? 5 : level == SourceLevels.Information ? 1 : 0));
            if (level != SourceLevels.Off)
                Check(events[0] == (TraceEventType.Information, 1, new SmbServerLogEvent("smb server listening", address.ToString())));
            if (level == SourceLevels.Verbose)
            {
                Check(events[1] is (TraceEventType.Verbose, 5, { Message: "bad header in compound", Address: null, Error: WireFormatException }));
                Check(events[2] is (TraceEventType.Verbose, 2, { Message: "read error", Address: null, Error: EndOfStreamException }));
                Check(events[3] is (TraceEventType.Verbose, 6, { Message: "decrypt error", Address: null, Error: InvalidDataException }));
                Check(events[4] is (TraceEventType.Verbose, 2, { Message: "read error", Address: null, Error: EndOfStreamException error }) &&
                    error.Message == "transport: read frame header: unexpected EOF");
            }
            logger.Close();

            async Task ExpectLogAsync(string expected)
            {
                var actual = await legacy.Reader.ReadAsync(stop.Token);
                if (actual != expected)
                    throw new InvalidOperationException($"Expected log '{expected}', received '{actual}'.");
            }
        }
    }

    private static async Task SendAndDisconnectAsync(IPEndPoint address, byte[] bytes, CancellationToken cancellationToken)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(address.Address, address.Port, cancellationToken);
        var stream = client.GetStream();
        if (bytes.Length > 0)
            await stream.WriteAsync(bytes, cancellationToken);
        client.Client.Shutdown(SocketShutdown.Send);
        Check(await stream.ReadAsync(new byte[1], cancellationToken) == 0);
    }

    private static void Check(bool condition)
    {
        if (!condition)
            throw new InvalidOperationException("Unexpected server logging behavior.");
    }

    private sealed class Collector : TraceListener
    {
        public ConcurrentQueue<(TraceEventType Level, int Id, SmbServerLogEvent Event)> Events { get; } = new ConcurrentQueue<(TraceEventType Level, int Id, SmbServerLogEvent Event)>();
        public override void Write(string? message) { }
        public override void WriteLine(string? message) { }

        public override void TraceData(TraceEventCache? eventCache, string source, TraceEventType eventType, int id, object? data)
        {
            if (data is SmbServerLogEvent record)
                Events.Enqueue((eventType, id, record));
        }
    }
}
