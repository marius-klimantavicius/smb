using System.Net;
using System.Text;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;
using FileInfo = Smb.Server.Vfs.FileInfo;

internal static class ChangeNotifyBatches
{
    private const ChangeNotifyFilter All = ChangeNotifyFilter.FileName | ChangeNotifyFilter.DirectoryName |
        ChangeNotifyFilter.Size | ChangeNotifyFilter.LastWrite;

    public static async Task RunAsync()
    {
        var backend = new DirectoryFixture();
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", backend)],
            Authentication = GuestAuthentication.CreateFactory(),
        });
        _ = server.ListenAndServeAsync();
        await using var client = await Peer.ConnectGuestAsync(server, TimeSpan.FromSeconds(30));
        await client.TreeConnectAsync("share");
        var directory = new WireId((await client.CreateAsync("", FileOpen, FileDirectoryFile)).Body[64..80]);

        await VerifyAsync([Entry("").WithUtf8Name([0xff])], [Entry("").WithUtf8Name([0xfe])], 32,
            [(1, "\uFFFD"), (2, "\uFFFD")]);

        FileInfo[] before = [Entry("grow"), Entry("é"), Entry("removed"), Entry("old-dir", isDirectory: true)];
        FileInfo[] after = [Entry("grow", 4), Entry("é") with { LastWriteTimestamp = new FiletimeTimestamp(1, 1) },
            Entry("a😀"), Entry("new-dir", isDirectory: true)];
        (uint Action, string Name)[] expected =
            [(3, "grow"), (3, "é"), (1, "a😀"), (1, "new-dir"), (2, "removed"), (2, "old-dir")];
        await VerifyAsync(before, after, 140, expected);
        await VerifyAsync(before, after, 139, null);

        var entries = Enumerable.Range(0, 1800).Select(index => Entry($"file-{index:D4}")).ToArray();
        await VerifyAsync([], entries, 57_600, entries.Select(entry => (1u, entry.Name)).ToArray());
        await client.CloseAsync(directory);

        async Task VerifyAsync(FileInfo[] before, FileInfo[] after, uint limit, (uint Action, string Name)[]? expected)
        {
            backend.SetEntries(before);
            var interim = await client.NotifyAsync(directory, All, limit);
            backend.SetEntries(after);
            var reply = await client.ReceiveAsync();
            CheckCompletion(reply, interim.Header, expected is null ? StatusNotifyEnumDirectory : StatusSuccess);
            if (expected is null)
                Check(GetOutputBuffer(reply).IsEmpty, "overflow output is empty");
            else
                Check(ReadRecords(reply).AsSpan().SequenceEqual(expected), $"batch with a {limit}-byte buffer");
        }
    }

    public static void CheckCompletion(Peer.Reply reply, Header interim, uint status)
    {
        Check(reply.Header.Status == status && reply.Header.Command == CmdChangeNotify &&
            reply.Header.MessageId == interim.MessageId && reply.Header.AsyncId == interim.AsyncId &&
            reply.Header.SessionId == interim.SessionId && reply.Header.Credit == 0 &&
            (reply.Header.Flags & (FlagServerToRedir | FlagAsyncCommand)) == (FlagServerToRedir | FlagAsyncCommand),
            $"completion header, expected status 0x{status:X8}, got 0x{reply.Header.Status:X8}");
    }

    public static ReadOnlySpan<byte> GetOutputBuffer(Peer.Reply reply)
    {
        var body = reply.Body;
        Check(body.Length >= 8 && ReadUInt16LittleEndian(body) == 9, "response structure size");
        int offset = ReadUInt16LittleEndian(body[2..]);
        var length = ReadUInt32LittleEndian(body[4..]);
        Check(offset == HeaderSize + 8 && length == reply.Packet.Length - offset, "response buffer offset and length");
        return reply.Packet.AsSpan(offset, (int)length);
    }

    public static (uint Action, string Name)[] ReadRecords(Peer.Reply reply)
    {
        var records = new List<(uint, string)>();
        var buffer = GetOutputBuffer(reply);
        while (true)
        {
            Check(buffer.Length >= 12, "notification record header");
            var next = ReadUInt32LittleEndian(buffer);
            var action = ReadUInt32LittleEndian(buffer[4..]);
            var nameLength = ReadUInt32LittleEndian(buffer[8..]);
            var recordLength = next == 0 ? buffer.Length : checked((int)next);
            Check(recordLength >= 12 && recordLength <= buffer.Length && recordLength % 4 == 0 &&
                nameLength <= recordLength - 12 && nameLength % 2 == 0, "notification record offset and name length");
            var nameEnd = 12 + (int)nameLength;
            Check(recordLength == ((nameEnd + 3) & ~3) && !buffer[nameEnd..recordLength].ContainsAnyExcept((byte)0),
                "notification record padding");
            records.Add((action, Encoding.Unicode.GetString(buffer[12..nameEnd])));
            if (next == 0)
                return records.ToArray();
            buffer = buffer[recordLength..];
        }
    }

    public static void CheckEmptyError(Peer.Reply reply) =>
        Check(reply.Body.SequenceEqual(new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }), "empty SMB2 error body");

    private static void Check(bool condition, string observation)
    {
        if (!condition)
            throw new InvalidDataException($"CHANGE_NOTIFY mismatch in {observation}.");
    }

    private static FileInfo Entry(string name, long size = 1, bool isDirectory = false) => new FileInfo(name, size, isDirectory, 0, default, default, default, default) { LastWriteTimestamp = new FiletimeTimestamp(1, 0) };

    private sealed class DirectoryFixture : IBackend, IHandle
    {
        private FileInfo[] _entries = [];

        public void SetEntries(FileInfo[] value) => Volatile.Write(ref _entries, value);
        public IHandle Open(OpenOptions options, CancellationToken cancellationToken) => this;
        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) => throw new NotSupportedException();
        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) => throw new NotSupportedException();
        public FileInfo Stat(CancellationToken cancellationToken) => new FileInfo("", 0, true, 0, default, default, default, default);
        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (pattern != "*")
                throw new NotSupportedException();
            return Volatile.Read(ref _entries);
        }
        public void Close(CancellationToken cancellationToken) { }
    }
}
