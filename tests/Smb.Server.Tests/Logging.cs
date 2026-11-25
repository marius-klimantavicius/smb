using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;

internal static class Logging
{
    internal static async Task RunAsync()
    {
        foreach (var level in new[] { SourceLevels.Off, SourceLevels.Information, SourceLevels.Verbose })
        {
            using var collector = new Collector();
            var logger = new TraceSource("Smb.Server.Tests", level);
            logger.Switch.Level = level;
            logger.Listeners.Clear();
            logger.Listeners.Add(collector);
            var legacy = new ConcurrentQueue<string>();
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await using var server = new SmbServer(new SmbServerOptions
            {
                EndPoint = new(IPAddress.Loopback, 0),
                Authentication = GuestAuthentication.CreateFactory(),
                Shares = [new DiskShare("share", new PipeBackend())],
                Log = legacy.Enqueue,
                Logger = logger
            });

            Task listening = server.ListenAndServeAsync(stop.Token);
            var address = server.LocalEndPoint!;
            byte[] malformed = new byte[4 + WireConstants.HeaderSize];
            malformed[3] = WireConstants.HeaderSize;
            await SendAndDisconnectAsync(address, malformed, stop.Token);
            await SendAndDisconnectAsync(address, new byte[] { 0, 0, 0, 4, 0xfd, (byte)'S', (byte)'M', (byte)'B' }, stop.Token);
            await SendAndDisconnectAsync(address, new byte[] { 0, 0 }, stop.Token);

            await stop.CancelAsync();
            await listening;
            Check(legacy.SequenceEqual([
                $"SMB server listening on {address}",
                "SMB connection closed (InvalidDataException)",
                "SMB connection closed (EndOfStreamException)"
            ]));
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
        }
    }

    private static async Task SendAndDisconnectAsync(IPEndPoint address, byte[] bytes, CancellationToken cancellationToken)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(address.Address, address.Port, cancellationToken);
        var stream = client.GetStream();
        await stream.WriteAsync(bytes, cancellationToken);
        client.Client.Shutdown(SocketShutdown.Send);
        Check(await stream.ReadAsync(new byte[1], cancellationToken) == 0);
    }

    private static void Check(bool condition)
    {
        if (!condition)
            throw new InvalidOperationException("Unexpected structured server log events.");
    }

    private sealed class Collector : TraceListener
    {
        public ConcurrentQueue<(TraceEventType Level, int Id, SmbServerLogEvent Event)> Events { get; } = new();
        public override void Write(string? message) { }
        public override void WriteLine(string? message) { }

        public override void TraceData(TraceEventCache? eventCache, string source, TraceEventType eventType, int id, object? data)
        {
            if (data is SmbServerLogEvent record)
                Events.Enqueue((eventType, id, record));
        }
    }
}
