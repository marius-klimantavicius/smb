using System.Buffers;
using System.Net;
using System.Text;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static ChangeNotifyBatches;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;

internal static class LocalChangeNotifications
{
    public static async Task RunAsync()
    {
        using var scratch = new Scratch();
        var accounts = new MemoryCredentials();
        accounts.Add("TEST", "alice", "secret");
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
            Authentication = NtlmServer.CreateFactory(accounts, "SRV")
        });
        var listening = server.ListenAndServeAsync();
        try
        {
            await VerifyAsync(server.LocalEndPoint!, scratch.Path);
            await VerifyOptionalSigningAsync(server.LocalEndPoint!);
        }
        finally
        {
            await server.DisposeAsync();
            await listening;
        }
    }

    private static async Task VerifyOptionalSigningAsync(IPEndPoint endpoint)
    {
        await using var peer = await Peer.ConnectAsync(endpoint);
        await peer.NegotiateAsync([DialectSMB302], SigningEnabled, default, CapLargeMTU);
        await peer.AuthenticateNtlmAsync("alice", "secret", "TEST");
        await peer.TreeConnectAsync("share");
        var opened = await peer.CreateAsync("", FileOpen, FileDirectoryFile);
        var id = new WireId(opened.Body[64..80]);
        foreach (bool signed in new[] { true, false })
        {
            var watch = await peer.NotifyAsync(id, ChangeNotifyFilter.FileName, signed: signed);
            await peer.CancelAsync(watch.Header);
            var reply = await peer.ReceiveAsync();
            CheckCompletion(reply, watch.Header, StatusCancelled);
            Check(((reply.Header.Flags & FlagSigned) != 0) == signed, "optional completion signing");
            if (signed)
                Check(peer.Signer!.Verify(reply.Packet), "optional completion signature");
            CheckEmptyError(reply);
        }
        await peer.CloseAsync(id);
    }

    private static async Task VerifyAsync(IPEndPoint endpoint, string root)
    {
        string oldPath = Path.Combine(root, "old.txt");
        string newPath = Path.Combine(root, "a🌲");
        File.WriteAllText(oldPath, "one");

        await using var peer = await Peer.ConnectAsync(endpoint);
        await peer.NegotiateAsync([DialectSMB302], (ushort)(SigningEnabled | SigningRequired), default, CapLargeMTU);
        await peer.AuthenticateNtlmAsync("alice", "secret", "TEST");
        await peer.TreeConnectAsync("share");
        var opened = await peer.CreateAsync("", FileOpen, FileDirectoryFile);
        var id = new WireId(opened.Body[64..80]);

        var zero = await ArmAsync(0);
        var directory = await ArmAsync(ChangeNotifyFilter.DirectoryName);
        var size = await ArmAsync(ChangeNotifyFilter.Size);
        var exact = await ArmAsync(ChangeNotifyFilter.FileName | (ChangeNotifyFilter)0x80000000, 48);
        var shortBuffer = await ArmAsync(ChangeNotifyFilter.FileName, 47);
        var noBuffer = await ArmAsync(ChangeNotifyFilter.FileName, 0);
        File.Move(oldPath, newPath);

        var waiting = new Dictionary<ulong, (Header Interim, uint Status)>
        {
            [exact.AsyncId] = (exact, StatusSuccess),
            [shortBuffer.AsyncId] = (shortBuffer, StatusNotifyEnumDirectory),
            [noBuffer.AsyncId] = (noBuffer, StatusNotifyEnumDirectory)
        };
        while (waiting.Count != 0)
        {
            var reply = await peer.ReceiveAsync();
            Check(waiting.Remove(reply.Header.AsyncId, out var watch), "rename filter");
            CheckSignedCompletion(reply, watch.Interim!, watch.Status);
            if (watch.Status == StatusSuccess)
                Check(ReadRecords(reply).AsSpan().SequenceEqual([(1u, "a🌲"), (2u, "old.txt")]),
                    "rename addition and removal");
            else
                Check(GetOutputBuffer(reply).IsEmpty, "overflow output is empty");
        }

        var fileName = await ArmAsync(ChangeNotifyFilter.FileName);
        var lastWrite = await ArmAsync(ChangeNotifyFilter.LastWrite);
        var timestamp = new DateTime(2020, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(newPath, timestamp);
        Check(File.GetLastWriteTimeUtc(newPath) == timestamp && new System.IO.FileInfo(newPath).Length == 3,
            "timestamp-only disk change");
        await CheckRecordAsync(lastWrite, 3, "a🌲");

        File.AppendAllText(newPath, " two");
        await CheckRecordAsync(size, 3, "a🌲");

        Directory.CreateDirectory(Path.Combine(root, "nested"));
        await CheckRecordAsync(directory, 1, "nested");

        await peer.CancelAsync(zero);
        var cancelled = await peer.ReceiveAsync();
        CheckSignedCompletion(cancelled, zero, StatusCancelled);
        CheckEmptyError(cancelled);

        await peer.CancelAsync(fileName, asynchronous: false);
        cancelled = await peer.ReceiveAsync();
        CheckSignedCompletion(cancelled, fileName, StatusCancelled);
        CheckEmptyError(cancelled);
        await peer.CancelAsync(fileName, asynchronous: false);
        await peer.SendAsync(CmdEcho, [4, 0, 0, 0]);
        await peer.CloseAsync(id);

        async Task<Header> ArmAsync(ChangeNotifyFilter filter, uint capacity = 4096)
        {
            var reply = await peer.NotifyAsync(id, filter, capacity);
            Check((reply.Header.Flags & FlagAsyncCommand) != 0 && reply.Header.Credit == 1 &&
                reply.Header.SessionId == peer.SessionId && reply.Header.AsyncId != 0, $"interim reply for {filter}");
            CheckEmptyError(reply);
            return reply.Header;
        }

        async Task CheckRecordAsync(Header interim, uint action, string name)
        {
            var reply = await peer.ReceiveAsync();
            CheckSignedCompletion(reply, interim, StatusSuccess);
            Check(ReadRecords(reply).AsSpan().SequenceEqual([(action, name)]), $"action {action} for {name}");
        }

        void CheckSignedCompletion(Peer.Reply reply, Header interim, uint status)
        {
            CheckCompletion(reply, interim, status);
            Check((reply.Header.Flags & FlagSigned) != 0 && peer.Signer!.Verify(reply.Packet), "completion signature");
        }
    }

    public static async Task ComparePinnedAsync(IPEndPoint endpoint, string root)
    {
        string source = Directory.CreateDirectory(Path.Combine(root, "source")).FullName;
        string destination = Directory.CreateDirectory(Path.Combine(root, "destination")).FullName;
        string oldPath = Path.Combine(source, "old.txt");
        string newPath = Path.Combine(destination, "new.txt");
        File.WriteAllText(oldPath, "one");

        await using var peer = await Peer.ConnectAsync(endpoint);
        var negotiate = await peer.NegotiateAsync([DialectSMB302], SigningEnabled, default, CapLargeMTU);
        Check(ReadUInt16LittleEndian(negotiate.Body[2..]) == SigningEnabled, "optional signing negotiation");
        await peer.AuthenticateNtlmAsync("alice", "secret", "TEST");
        await peer.TreeConnectAsync("share");
        var sourceId = await OpenDirectoryAsync("source");
        var destinationId = await OpenDirectoryAsync("destination");

        var removed = await ArmAsync(sourceId, ChangeNotifyFilter.DirectoryName);
        var added = await ArmAsync(destinationId, 0, signed: false);
        var sourceSize = await ArmAsync(sourceId, ChangeNotifyFilter.Size);
        // Move the file on the local share so both directories change in the same operation.
        File.Move(oldPath, newPath);
        var first = await peer.ReceiveAsync();
        var second = await peer.ReceiveAsync();
        if (first.Header.AsyncId != removed.AsyncId)
            (first, second) = (second, first);
        CheckRecord(first, removed, 2, "old.txt");
        CheckRecord(second, added, 1, "new.txt");

        var file = await peer.CreateAsync("destination/new.txt", FileOpen);
        var fileId = new WireId(file.Body[64..80]);
        var metadata = await ArmAsync(destinationId, ChangeNotifyFilter.LastWrite | ChangeNotifyFilter.Attributes);
        var size = await ArmAsync(destinationId, ChangeNotifyFilter.Size);
        var timestamp = new DateTime(2020, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        var basic = new ArrayBufferWriter<byte>();
        new FileBasicInformation { LastWriteTime = (ulong)timestamp.ToFileTimeUtc() }.Append(basic);
        await peer.SetInfoAsync(fileId, FileBasicInfoClass, basic.WrittenSpan.ToArray());
        Check(File.GetLastWriteTimeUtc(newPath) == timestamp && new System.IO.FileInfo(newPath).Length == 3,
            "timestamp-only disk change");
        // Let the timestamp-only change span a poll. An unexpected completion will precede the size control.
        await Task.Delay(TimeSpan.FromMilliseconds(800));
        await peer.WriteAsync(fileId, " two"u8.ToArray(), offset: 3);
        // NTFS directory enumeration can report the previous size until the writer closes.
        var close = peer.Build(CmdClose, Peer.CloseBody(fileId));
        peer.Signer!.SignClient(close);
        await peer.WritePacketAsync(close);
        first = await peer.ReceiveAsync();
        second = await peer.ReceiveAsync();
        if (first.Header.Command != CmdClose)
            (first, second) = (second, first);
        Check(first.Header.Command == CmdClose && first.Header.Status == StatusSuccess &&
            first.Header.MessageId == ReadUInt64LittleEndian(close.AsSpan(24)), "writer close");
        CheckRecord(second, size, 3, "new.txt");

        File.WriteAllText(Path.Combine(source, "control.txt"), "");
        CheckRecord(await peer.ReceiveAsync(), sourceSize, 1, "control.txt");
        File.WriteAllText(Path.Combine(destination, "control.txt"), "");
        CheckRecord(await peer.ReceiveAsync(), metadata, 1, "control.txt");

        await peer.CloseAsync(sourceId);
        await peer.CloseAsync(destinationId);
        Console.WriteLine("Cross-directory move, timestamp-only update, size change and filter controls passed.");

        async Task<WireId> OpenDirectoryAsync(string path)
        {
            var opened = await peer.CreateAsync(path, FileOpen, FileDirectoryFile);
            return new WireId(opened.Body[64..80]);
        }

        async Task<Header> ArmAsync(WireId id, ChangeNotifyFilter filter, bool signed = true)
        {
            var reply = await peer.NotifyAsync(id, filter, signed: signed, creditCharge: 0);
            Check(reply.Header.Flags == (FlagServerToRedir | FlagAsyncCommand) && reply.Header.Credit == 0 &&
                reply.Header.SessionId == peer.SessionId && reply.Header.AsyncId != 0 && reply.Body.IsEmpty,
                $"interim reply for {filter}");
            return reply.Header;
        }

        void CheckRecord(Peer.Reply reply, Header interim, uint action, string name)
        {
            Check(reply.Header.Status == StatusSuccess && reply.Header.Command == CmdChangeNotify &&
                reply.Header.MessageId == interim.MessageId && reply.Header.AsyncId == interim.AsyncId &&
                reply.Header.SessionId == interim.SessionId && reply.Header.Credit == 1, $"completion header for {name}");
            byte[] encoded = Encoding.Unicode.GetBytes(name);
            ReadOnlySpan<byte> body = reply.Body;
            Check(body.Length == 12 + encoded.Length && ReadUInt32LittleEndian(body) == 0 &&
                ReadUInt32LittleEndian(body[4..]) == action && ReadUInt32LittleEndian(body[8..]) == encoded.Length &&
                body[12..].SequenceEqual(encoded), $"action {action} for {name}, got {Convert.ToHexString(body)}");
            Check((reply.Header.Flags & ~FlagSigned) == (FlagServerToRedir | FlagAsyncCommand),
                $"unexpected completion flags for {name}");
            if ((reply.Header.Flags & FlagSigned) != 0)
                Check(peer.Signer!.Verify(reply.Packet), $"completion signature for {name}");
        }
    }

    private static void Check(bool condition, string observation)
    {
        if (!condition)
            throw new InvalidDataException($"CHANGE_NOTIFY mismatch in {observation}.");
    }
}
