using System.Net;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;
using FileInfo = Smb.Server.Vfs.FileInfo;

internal static class BackendContract
{
    private static readonly DateTimeOffset Modified = new(2024, 1, 2, 3, 4, 5, TimeSpan.Zero);
    private static readonly DateTimeOffset CreatedAt = Modified.AddYears(-1);
    private static readonly DateTimeOffset AccessedAt = Modified.AddMinutes(1);
    private static readonly DateTimeOffset WrittenAt = Modified.AddMinutes(2);
    private static readonly DateTimeOffset ChangedAt = Modified.AddMinutes(3);

    public static async Task RunAsync()
    {
        using var scratch = new Scratch();
        string path = Path.Combine(scratch.Path, "ordinary.txt");
        File.WriteAllText(path, "abc");
        File.SetLastWriteTimeUtc(path, Modified.UtcDateTime);
        var backend = new Backend(new LocalBackend(scratch.Path));
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", backend)],
            Authentication = GuestAuthentication.CreateFactory(),
            Log = _ => { }
        });
        _ = server.ListenAndServeAsync();
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");
        var file = await client.CreateAsync("ordinary.txt", FileOpen);
        var id = new WireId(file.Body[64..80]);
        CheckMetadata(file.Body[8..]);

        var data = await client.ReadAsync(id, 8, offset: 1);
        if (ReadUInt16LittleEndian(data.Body[2..]) != HeaderSize + 16 ||
            ReadUInt32LittleEndian(data.Body[4..]) != 2 || !data.Body[16..].SequenceEqual("bc"u8))
            throw new InvalidOperationException("A short read with EOF must return the available bytes.");
        await client.ReadAsync(id, 8, offset: 3, expectedStatus: StatusEndOfFile);
        await client.ReadAsync(id, 0, expectedStatus: StatusEndOfFile);
        if (Volatile.Read(ref backend.Reads) != 3)
            throw new InvalidOperationException("The server did not dispatch all reads through ReadWithResult.");

        var query = await client.QueryInfoAsync(id, InfoFile, FileBasicInfoClass, 40);
        CheckMetadata(query.Body[8..]);
        var closed = await client.CloseAsync(id);
        CheckMetadata(closed.Body[8..]);
    }

    private static void CheckMetadata(ReadOnlySpan<byte> times)
    {
        if (ReadUInt64LittleEndian(times) != Filetime.TimeToFiletime(CreatedAt) ||
            ReadUInt64LittleEndian(times[8..]) != Filetime.TimeToFiletime(AccessedAt) ||
            ReadUInt64LittleEndian(times[16..]) != Filetime.TimeToFiletime(WrittenAt) ||
            ReadUInt64LittleEndian(times[24..]) != Filetime.TimeToFiletime(ChangedAt))
            throw new InvalidOperationException("The server did not report the timestamps supplied by the backend wrapper.");
    }

    private sealed class Backend(LocalBackend local) : IBackend
    {
        public int Reads;

        public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default) =>
            new Handle(this, (IReadResultHandle)local.Open(options, cancellationToken));

        private sealed class Handle(Backend backend, IReadResultHandle inner) : IReadResultHandle
        {
            public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) =>
                inner.Read(offset, buffer, cancellationToken);

            public HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken)
            {
                Interlocked.Increment(ref backend.Reads);
                return inner.ReadWithResult(offset, buffer, cancellationToken);
            }

            public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) =>
                inner.Write(offset, buffer, cancellationToken);

            public void Close(CancellationToken cancellationToken) => inner.Close(cancellationToken);

            public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
                inner.Enumerate(pattern, cancellationToken);

            public FileInfo Stat(CancellationToken cancellationToken)
            {
                var info = inner.Stat(cancellationToken) with
                {
                    ChangeTimestamp = Filetime.FiletimeToTime(Filetime.TimeToFiletime(Modified))
                };
                return info with { CreationTime = CreatedAt, LastAccess = AccessedAt, LastWrite = WrittenAt, ChangeTime = ChangedAt };
            }
        }
    }
}
