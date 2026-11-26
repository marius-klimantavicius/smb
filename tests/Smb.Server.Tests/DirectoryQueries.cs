using System.Net;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;

internal static class DirectoryQueries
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
            await CompareAsync(server.LocalEndPoint!);
        }
        finally
        {
            await server.DisposeAsync();
            await listening;
        }
    }

    public static async Task CompareAsync(EndPoint endpoint)
    {
        await using var peer = await Peer.ConnectAsync(endpoint);
        await peer.NegotiateAsync([DialectSMB302], SigningEnabled, default, CapLargeMTU);
        await peer.AuthenticateNtlmAsync("alice", "secret", "TEST");
        await peer.TreeConnectAsync("share");

        const string first = "alpha.txt", second = "b.txt", added = "c.txt";
        await CreateFileAsync(second);
        await CreateFileAsync(first);
        const uint fileListDirectory = 1;
        WireId directory = await OpenAsync("", FileOpen, FileDirectoryFile, fileListDirectory);
        WireId other = await OpenAsync("", FileOpen, FileDirectoryFile, fileListDirectory);
        Check(directory != other, "independent directory opens");

        uint firstFits = FileDirInfoMinSize + 2u * (uint)first.Length;
        uint firstFitsIdBoth = FileIdBothDirInfoMinSize + 2u * (uint)first.Length;
        // The window could hold b.txt by itself, so this also checks that the scan stops at alpha.txt.
        await QueryAsync("first window under budget", directory, "*", [], budget: firstFits - 1);
        await QueryAsync("unflagged retry at first entry threshold", directory, "*", [first], budget: firstFits);
        await QueryAsync("return-single after partial page", directory, second, [], QueryDirReturnSingle);
        await QueryAsync("return-single on fresh handle", other, "*", [first, second], QueryDirReturnSingle);
        await QueryAsync("continue after return-single", other, "*", []);
        await QueryAsync("restart with return-single", directory, "*", [first, second],
            QueryDirRestartScans | QueryDirReturnSingle);
        await QueryAsync("continue after restart", directory, second, []);
        await QueryAsync("reopen with a different pattern", directory, "b.*", [second], QueryDirReopen);
        await QueryAsync("reopen left the other handle exhausted", other, "*", []);
        await QueryAsync("continue after reopen", directory, "*", []);

        await CreateFileAsync(added);
        await QueryAsync("new entry on exhausted handle", directory, added, []);
        await QueryAsync("restart sees the new file", directory, added, [added], QueryDirRestartScans);
        await QueryAsync("reopen with return-single and an undersized window", directory, "*", [],
            QueryDirReopen | QueryDirReturnSingle, firstFitsIdBoth - 1, FileIdBothDirectoryInformation);
        await QueryAsync("unflagged retry with an empty pattern", directory, "", [first, second, added],
            infoClass: FileIdBothDirectoryInformation);
        await QueryAsync("continue after successful retry", directory, added, [], infoClass: FileIdBothDirectoryInformation);
        await peer.CloseAsync(other);
        await peer.CloseAsync(directory);

        async Task<WireId> OpenAsync(string path, uint disposition, uint options, uint access)
        {
            const uint impersonation = 2, shareReadWriteDelete = 7;
            byte[] body = Peer.CreateBody(path, disposition, options);
            WriteUInt32LittleEndian(body.AsSpan(4), impersonation);
            WriteUInt32LittleEndian(body.AsSpan(24), access);
            WriteUInt32LittleEndian(body.AsSpan(32), shareReadWriteDelete);
            var reply = await peer.SendAsync(CmdCreate, body);
            return new WireId(reply.Body[64..80]);
        }

        async Task CreateFileAsync(string path)
        {
            const uint fileWriteData = 2, fileNonDirectoryFile = 0x40;
            WireId handle = await OpenAsync(path, FileOverwriteIf, fileNonDirectoryFile, fileWriteData);
            await peer.WriteAsync(handle, "abc"u8.ToArray());
            await peer.CloseAsync(handle);
        }

        async Task QueryAsync(string step, WireId id, string pattern, string[] names,
            byte flags = 0, uint budget = 4096, byte infoClass = FileDirectoryInformation)
        {
            uint status = names.Length == 0 ? StatusNoMoreFiles : StatusSuccess;
            var reply = await peer.DirectoryAsync(id, pattern, status, flags, budget, infoClass);
            Check(reply.Header.Flags == (FlagServerToRedir | FlagSigned) && reply.Header.NextCommand == 0 &&
                reply.Header.SessionId == peer.SessionId && reply.Header.TreeId == peer.TreeId &&
                peer.Signer!.Verify(reply.Packet), $"{step} response header and signature");
            CheckPage(reply.Body, infoClass, names, step);
            Console.WriteLine($"{step}: 0x{reply.Header.Status:X8} [{string.Join(", ", names)}]");
        }
    }

    private static void CheckPage(ReadOnlySpan<byte> body, byte infoClass, string[] names, string step)
    {
        if (names.Length == 0)
        {
            Check(body.SequenceEqual(new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }), $"{step} error body");
            return;
        }

        Check(body.Length >= 8 && ReadUInt16LittleEndian(body) == 9 &&
            ReadUInt16LittleEndian(body[2..]) == HeaderSize + 8 && ReadUInt32LittleEndian(body[4..]) == body.Length - 8,
            $"{step} output buffer header");
        body = body[8..];
        int fixedSize = infoClass == FileIdBothDirectoryInformation ? FileIdBothDirInfoMinSize : FileDirInfoMinSize;
        for (int i = 0; i < names.Length; i++)
        {
            byte[] name = Utf16ToBytes(names[i]);
            int length = (fixedSize + name.Length + 7) & ~7;
            int next = i + 1 == names.Length ? 0 : length;
            Check(body.Length >= length && ReadUInt32LittleEndian(body) == next &&
                ReadUInt64LittleEndian(body[40..]) == 3 && ReadUInt32LittleEndian(body[60..]) == name.Length &&
                body.Slice(fixedSize, name.Length).SequenceEqual(name), $"{step} record {i} for {names[i]}");
            body = body[length..];
        }
        Check(body.IsEmpty, $"{step} trailing entries");
    }

    private static void Check(bool condition, string observation)
    {
        if (!condition)
            throw new InvalidDataException($"QUERY_DIRECTORY mismatch in {observation}.");
    }
}
