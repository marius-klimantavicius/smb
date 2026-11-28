using System.Buffers;
using System.Net;
using Smb.Authentication;
using Smb.Host;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;
using SetInfoRequest = Smb.Server.Vfs.SetInfoRequest;

internal static class MemoryTimestamps
{
    public static async Task RunAsync()
    {
        const string name = "timestamps";
        var backend = new MemoryBackend();
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", backend)],
            Authentication = GuestAuthentication.CreateFactory(),
        });
        _ = server.ListenAndServeAsync();
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");
        var id = new WireId((await client.CreateAsync(name, FileOpenIf)).Body[64..80]);

        var handle = backend.Open(new OpenOptions(name, CreateDisposition.Open));
        var created = handle.Stat().LastWrite;
        Verify(created.EqualsExact(created.ToLocalTime()), "local offset on creation");
        ulong expectedFiletime = 0;
        FiletimeTimestamp expectedTimestamp = default;
        foreach (var (filetime, timestamp) in new (ulong, FiletimeTimestamp?)[]
        {
            (133_486_382_451_234_567, new FiletimeTimestamp(1_704_164_645, 123_456_700)),
            (0, null),
            (ulong.MaxValue, null),
            (94_354_848_000_000_000, new FiletimeTimestamp(-2_208_988_800, 0)),
            (116_444_735_999_999_999, new FiletimeTimestamp(-1, 999_999_900)),
            (1, new FiletimeTimestamp(-11_644_473_600, 100)),
            (2_650_467_744_000_000_000, new FiletimeTimestamp(253_402_300_800, 0)),
        })
        {
            if (timestamp is { } exact)
            {
                expectedFiletime = filetime;
                expectedTimestamp = exact;
            }

            var basic = new ArrayBufferWriter<byte>();
            new FileBasicInformation { LastWriteTime = filetime }.Append(basic);
            await client.SetInfoAsync(id, FileBasicInfoClass, basic.WrittenSpan.ToArray());
            var metadata = handle.Stat();
            Verify(metadata.LastWriteTimestamp == expectedTimestamp, $"{filetime} stored timestamp");
            expectedTimestamp.TryToDateTimeOffset(out var projected);
            Verify(metadata.CreationTime.EqualsExact(projected) && metadata.LastAccess.EqualsExact(projected)
                && metadata.LastWrite.EqualsExact(projected) && metadata.ChangeTime.EqualsExact(projected),
                $"{filetime} managed timestamp projections");
            VerifyTimes((await client.QueryInfoAsync(id, InfoFile, FileBasicInfoClass, 40)).Body[8..], expectedFiletime);
        }

        // The memory example ignores the other SET_INFO timestamp fields.
        var ignored = new ArrayBufferWriter<byte>();
        new FileBasicInformation { CreationTime = 1, LastAccessTime = 1, ChangeTime = 1 }.Append(ignored);
        await client.SetInfoAsync(id, FileBasicInfoClass, ignored.WrittenSpan.ToArray());
        VerifyTimes((await client.CloseAsync(id)).Body[8..], expectedFiletime);
        var reopened = await client.CreateAsync(name, FileOpen);
        VerifyTimes(reopened.Body[8..], expectedFiletime);
        var reopenedId = new WireId(reopened.Body[64..80]);
        var directoryId = new WireId((await client.CreateAsync("", FileOpen)).Body[64..80]);
        VerifyTimes((await client.DirectoryAsync(directoryId, name)).Body[16..], expectedFiletime);

        foreach (var impossible in new[] { new FiletimeTimestamp(-11_644_473_601, 0), Filetime.FiletimeToTime(1UL << 63) })
        {
            ((ISetInfoer)handle).SetInfo(new SetInfoRequest { LastWriteTimestamp = impossible });
            VerifyTimes((await client.QueryInfoAsync(reopenedId, InfoFile, FileBasicInfoClass, 40)).Body[8..], 0);
        }

        var legacy = new DateTimeOffset(1969, 1, 2, 3, 4, 5, TimeSpan.FromHours(2));
        ((ISetInfoer)handle).SetInfo(new SetInfoRequest { LastWriteTime = legacy });
        var stat = handle.Stat();
        Verify(stat.LastWrite.EqualsExact(legacy) && stat.LastWriteTimestamp is null, "legacy direct SET_INFO");
        VerifyTimes((await client.QueryInfoAsync(reopenedId, InfoFile, FileBasicInfoClass, 40)).Body[8..],
            Filetime.TimeToFiletime(legacy));

        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        try
        {
            ((ISetInfoer)handle).SetInfo(new SetInfoRequest { LastWriteTimestamp = expectedTimestamp }, canceled.Token);
            throw new InvalidOperationException("Memory SET_INFO accepted cancellation");
        }
        catch (OperationCanceledException) { }
        Verify(handle.Stat().LastWrite.EqualsExact(legacy), "canceled SET_INFO preserved stored timestamp");

        ((ISetInfoer)handle).SetInfo(new SetInfoRequest { LastWriteTimestamp = expectedTimestamp });
        handle.Write(0, [1]);
        var shortRead = await client.ReadAsync(reopenedId, 2);
        Verify(shortRead.Body[16..].SequenceEqual(new byte[] { 1 }), "short SMB READ returned the file byte");
        await client.ReadAsync(reopenedId, 2, offset: 1, expectedStatus: StatusEndOfFile);
        await client.ReadAsync(reopenedId, 0, expectedStatus: StatusEndOfFile);
        var afterWrite = handle.Stat();
        Verify(afterWrite.LastWrite.EqualsExact(afterWrite.LastWrite.ToLocalTime()), "local offset after WRITE");
        Verify(afterWrite.Size == 1 && afterWrite.LastWrite > legacy && afterWrite.LastWriteTimestamp is null,
            "WRITE replaced the explicit modification time");
        var overwritten = backend.Open(new OpenOptions(name, CreateDisposition.Overwrite));
        Verify(overwritten.Stat() == (afterWrite with { Size = 0 }), "overwrite truncated data and preserved timestamps");
        VerifyTimes((await client.QueryInfoAsync(reopenedId, InfoFile, FileBasicInfoClass, 40)).Body[8..],
            Filetime.TimeToFiletime(afterWrite.LastWrite));
        overwritten.Close();
        handle.Close();
    }

    private static void VerifyTimes(ReadOnlySpan<byte> timestamps, ulong expected)
    {
        for (var offset = 0; offset < 32; offset += 8)
            Verify(ReadUInt64LittleEndian(timestamps[offset..]) == expected, $"FILETIME {expected} at offset {offset}");
    }

    private static void Verify(bool condition, string description)
    {
        if (!condition)
            throw new InvalidOperationException($"Memory SET_INFO: {description}");
    }
}
