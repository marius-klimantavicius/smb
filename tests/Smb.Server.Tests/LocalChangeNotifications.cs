using System.Buffers;
using System.Net;
using System.Text;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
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
            await CompareAsync(server.LocalEndPoint!, scratch.Path, signCompletions: true);
        }
        finally
        {
            await server.DisposeAsync();
            await listening;
        }
    }

    public static async Task CompareAsync(IPEndPoint endpoint, string root, bool signCompletions)
    {
        string source = Directory.CreateDirectory(Path.Combine(root, "source")).FullName;
        string destination = Directory.CreateDirectory(Path.Combine(root, "destination")).FullName;
        string oldPath = Path.Combine(source, "old.txt");
        string newPath = Path.Combine(destination, "new.txt");
        File.WriteAllText(oldPath, "one");

        await using var peer = await Peer.ConnectAsync(endpoint);
        var negotiate = await peer.NegotiateAsync([DialectSMB302], SigningEnabled, default, CapLargeMTU);
        Check(ReadUInt16LittleEndian(negotiate.Body[2..]) == SigningEnabled, "optional signing negotiation");
        await peer.AuthenticateNtlmAsync("alice", "secret", "TEST", (byte)SigningEnabled);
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
        CheckRecord(second, added, 1, "new.txt", signedRequest: false);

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
            var reply = await peer.NotifyAsync(id, filter, signed: signed);
            Check(reply.Header.Flags == (FlagServerToRedir | FlagAsyncCommand) && reply.Header.Credit == 0 &&
                reply.Header.SessionId == peer.SessionId && reply.Header.AsyncId != 0 && reply.Body.IsEmpty,
                $"interim reply for {filter}");
            return reply.Header;
        }

        void CheckRecord(Peer.Reply reply, Header interim, uint action, string name, bool signedRequest = true)
        {
            Check(reply.Header.Status == StatusSuccess && reply.Header.Command == CmdChangeNotify &&
                reply.Header.MessageId == interim.MessageId && reply.Header.AsyncId == interim.AsyncId &&
                reply.Header.SessionId == interim.SessionId && reply.Header.Credit == 1, $"completion header for {name}");
            byte[] encoded = Encoding.Unicode.GetBytes(name);
            ReadOnlySpan<byte> body = reply.Body;
            Check(body.Length == 12 + encoded.Length && ReadUInt32LittleEndian(body) == 0 &&
                ReadUInt32LittleEndian(body[4..]) == action && ReadUInt32LittleEndian(body[8..]) == encoded.Length &&
                body[12..].SequenceEqual(encoded), $"action {action} for {name}, got {Convert.ToHexString(body)}");
            bool expectSignature = signCompletions && signedRequest;
            uint flags = FlagServerToRedir | FlagAsyncCommand | (expectSignature ? FlagSigned : 0);
            Check(reply.Header.Flags == flags, $"completion flags for {name}, got 0x{reply.Header.Flags:X8}, expected 0x{flags:X8}");
            if (expectSignature)
                Check(peer.Signer!.Verify(reply.Packet), $"completion signature for {name}");
        }
    }

    private static void Check(bool condition, string observation)
    {
        if (!condition)
            throw new InvalidDataException($"CHANGE_NOTIFY mismatch in {observation}.");
    }
}
