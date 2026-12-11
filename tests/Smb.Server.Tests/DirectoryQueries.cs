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
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
            Authentication = NtlmServer.CreateFactory(accounts, "SRV"),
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

    public static async Task CompareAsync(EndPoint endpoint, bool pinned = false)
    {
        await using var peer = await Peer.ConnectAsync(endpoint);
        await peer.NegotiateAsync([DialectSMB302], SigningEnabled, default, CapLargeMTU);
        await peer.AuthenticateNtlmAsync("alice", "secret", "TEST");
        await peer.TreeConnectAsync("share");

        const uint fileListDirectory = 1;

        var createDirectory = Peer.CreateBody("listing", FileCreate, FileDirectoryFile);
        var created = await peer.SendAsync(CmdCreate, createDirectory, expectedStatus: pinned ? StatusObjectNameCollision : StatusSuccess);
        if (!pinned)
        {
            Check(ReadUInt32LittleEndian(created.Body[4..]) == FileCreated && ReadUInt32LittleEndian(created.Body[56..]) == 0x10, "exclusive CREATE action and directory attributes");
            await peer.CloseAsync(new WireId(created.Body[64..80]));
        }

        await CreateFileAsync("listing/marker");
        await peer.SendAsync(CmdCreate, createDirectory, expectedStatus: StatusObjectNameCollision);
        await peer.SendAsync(CmdCreate, Peer.CreateBody("listing/marker", FileCreate, FileDirectoryFile), expectedStatus: StatusObjectNameCollision);

        var marker = await OpenAsync("listing/marker", FileOpen, 0, access: 1);
        var read = await peer.ReadAsync(marker, 3);
        Check(read.Body[16..].SequenceEqual("abc"u8), "collisions preserve the marker contents");
        await peer.CloseAsync(marker);

        const string first = "alpha.txt", second = "b.txt", added = "c.txt";
        const string unicode = "水é.txt";
        await CreateFileAsync($"listing/{second}");
        await CreateFileAsync($"listing/{first}");

        var directory = await OpenAsync("listing", FileOpen, FileDirectoryFile, fileListDirectory);
        var other = await OpenAsync("listing", FileOpen, FileDirectoryFile, fileListDirectory);
        Check(directory != other, "independent directory opens");

        var firstFits = FileDirInfoMinSize + 2u * (uint)first.Length;
        var firstFitsIdBoth = FileIdBothDirInfoMinSize + 2u * (uint)first.Length;

        // The window could hold b.txt by itself, so this also checks that the scan stops at alpha.txt.
        var small = pinned ? StatusNoMoreFiles : StatusBufferTooSmall;
        await QueryAsync("first window under budget", directory, "*.txt", [], budget: firstFits - 1, error: small);
        await QueryAsync("unflagged retry at first entry threshold", directory, pinned ? "*.txt" : "", [first], budget: firstFits);
        if (!pinned)
            await QueryAsync("undersized continuation retains the second entry", directory, "", [], budget: 73, error: small);

        await QueryAsync("return-single after partial page", directory, "ignored*", pinned ? [] : [second], QueryDirReturnSingle);
        await QueryAsync("directory completed", directory, "", []);
        await QueryAsync("return-single on fresh handle", other, "*.txt", pinned ? [first, second] : [first], QueryDirReturnSingle);
        await QueryAsync("continue after return-single", other, "", pinned ? [] : [second]);
        await QueryAsync("restart with return-single", directory, pinned ? "*.txt" : "", pinned ? [first, second] : [first], QueryDirRestartScans | QueryDirReturnSingle);
        await QueryAsync("continue after restart", directory, "", pinned ? [] : [second]);
        await QueryAsync("reopen with a different pattern", directory, "b.*", [second], QueryDirReopen);
        await QueryAsync("reopen left the other handle exhausted", other, "*", []);
        await QueryAsync("continue after reopen", directory, "*", []);

        await CreateFileAsync($"listing/{added}");
        await QueryAsync("new entry on exhausted handle", directory, added, []);
        await QueryAsync("restart sees the new file", directory, added, [added], QueryDirRestartScans);
        await QueryAsync("reopen with return-single and an undersized window", directory, "*.txt", [], QueryDirReopen | QueryDirReturnSingle, firstFitsIdBoth - 1, FileIdBothDirectoryInformation, small);
        await QueryAsync("unflagged retry with the saved pattern", directory, pinned ? "*.txt" : "", [first, second, added], infoClass: FileIdBothDirectoryInformation);
        await QueryAsync("continue after successful retry", directory, added, [], infoClass: FileIdBothDirectoryInformation);

        if (!pinned)
        {
            await CreateFileAsync($"listing/{unicode}");

            var unicodeFits = FileIdBothDirInfoMinSize + 2u * (uint)unicode.Length;
            await QueryAsync("Unicode record fits its encoded byte budget exactly", directory, unicode, [unicode], QueryDirReopen, unicodeFits, FileIdBothDirectoryInformation);
            const int fullRecordHeaderSize = 68;

            var fullBudget = fullRecordHeaderSize + 2u * (uint)unicode.Length;
            await QueryAsync("undersized full directory window", directory, unicode, [], QueryDirReopen, fullBudget - 1, FileFullDirectoryInformation, StatusBufferTooSmall);
            await QueryAsync("Unicode full directory record fits exactly on retry", directory, "", [unicode], budget: fullBudget, infoClass: FileFullDirectoryInformation);
            await QueryAsync("aligned full directory records", directory, "*.txt", [first, second, added, unicode], QueryDirReopen, infoClass: FileFullDirectoryInformation);
            await QueryAsync("full directory scan is exhausted", directory, "", [], infoClass: FileFullDirectoryInformation);

            var bothBudget = 94 + 2u * (uint)unicode.Length;
            await QueryAsync("undersized both directory record", directory, unicode, [], QueryDirReopen, bothBudget - 1, FileBothDirectoryInformation, StatusBufferTooSmall);
            await QueryAsync("both directory Unicode record fits exactly on retry", directory, "", [unicode], budget: bothBudget, infoClass: FileBothDirectoryInformation);
            await QueryAsync("both directory aligned records", directory, "*.txt", [first, second, added, unicode], QueryDirReopen, infoClass: FileBothDirectoryInformation);
            await QueryAsync("reject unknown directory class", directory, "", [], infoClass: 255, error: StatusInvalidInfoClass);
            await QueryAsync("negotiate fallback from unsupported extended directory class", directory, "", [], infoClass: 81, error: StatusNotSupported);

            var namesBudget = 12 + 2u * (uint)unicode.Length;
            await QueryAsync("names-only record fits its encoded byte budget exactly", directory, unicode, [unicode], QueryDirReopen | QueryDirReturnSingle, namesBudget, FileNamesInformation);
            await QueryAsync("aligned names-only records", directory, "*.txt", [first, second, added, unicode], QueryDirReopen, infoClass: FileNamesInformation);

            var compound = Peer.Compound(peer.Build(CmdEcho, [4, 0, 0, 0], FlagSigned), peer.Build(CmdQueryDirectory, Peer.DirectoryBody(directory, "b.*", QueryDirReopen, 4096, FileDirectoryInformation), FlagSigned));
            var next = (int)ReadUInt32LittleEndian(compound.AsSpan(20));
            peer.Signer!.SignClient(compound.AsSpan(0, next));
            peer.Signer.SignClient(compound.AsSpan(next));
            await peer.WritePacketAsync(compound);

            var reply = await peer.ReceiveAsync();
            var responseNext = (int)reply.Header.NextCommand;
            Check(responseNext == HeaderSize + 8 && reply.Header.Status == StatusSuccess, "compound ECHO");

            var queryHeader = new Header();
            queryHeader.Parse(reply.Packet.AsSpan(responseNext));
            Check(queryHeader.Command == CmdQueryDirectory && queryHeader.Status == StatusSuccess && peer.Signer.Verify(reply.Packet.AsSpan(0, responseNext)) && peer.Signer.Verify(reply.Packet.AsSpan(responseNext)),
                "compound directory response and signatures");
            CheckPage(reply.Packet.AsSpan(responseNext + HeaderSize), FileDirectoryInformation, [second], "compound output offset relative to directory response", 4096, pinned);

            var twoFit = ((firstFits + 7) & ~7u) + FileDirInfoMinSize + 2u * (uint)second.Length;
            await QueryAsync("first record aligned, final record fits exactly", directory, "*.txt", [first, second], QueryDirReopen, twoFit);
            await QueryAsync("resume after a page with a short final record", directory, "", [added, unicode]);
            await QueryAsync("partial scan released on close", directory, "*.txt", [first], QueryDirReopen | QueryDirReturnSingle);
        }

        await peer.CloseAsync(other);
        await peer.CloseAsync(directory);

        async Task<WireId> OpenAsync(string path, uint disposition, uint options, uint access)
        {
            const uint impersonation = 2, shareReadWriteDelete = 7;

            var body = Peer.CreateBody(path, disposition, options);
            WriteUInt32LittleEndian(body.AsSpan(4), impersonation);
            WriteUInt32LittleEndian(body.AsSpan(24), access);
            WriteUInt32LittleEndian(body.AsSpan(32), shareReadWriteDelete);

            var reply = await peer.SendAsync(CmdCreate, body);
            return new WireId(reply.Body[64..80]);
        }

        async Task CreateFileAsync(string path)
        {
            const uint fileWriteData = 2, fileNonDirectoryFile = 0x40;

            var handle = await OpenAsync(path, FileOverwriteIf, fileNonDirectoryFile, fileWriteData);
            await peer.WriteAsync(handle, "abc"u8.ToArray());
            await peer.CloseAsync(handle);
        }

        async Task QueryAsync(string step, WireId id, string pattern, string[] names, byte flags = 0, uint budget = 4096, byte infoClass = FileDirectoryInformation, uint error = StatusNoMoreFiles)
        {
            var status = names.Length == 0 ? error : StatusSuccess;
            var reply = await peer.DirectoryAsync(id, pattern, status, flags, budget, infoClass, omitEmptyBuffer: !pinned);
            Check(reply.Header.Flags == (FlagServerToRedir | FlagSigned) && reply.Header.NextCommand == 0 && reply.Header.SessionId == peer.SessionId && reply.Header.TreeId == peer.TreeId &&
                peer.Signer!.Verify(reply.Packet), $"{step} response header and signature");
            CheckPage(reply.Body, infoClass, names, step, budget, pinned);
            Console.WriteLine($"{step}: 0x{reply.Header.Status:X8} [{string.Join(", ", names)}]");
        }
    }

    private static void CheckPage(ReadOnlySpan<byte> body, byte infoClass, string[] names, string step, uint budget, bool pinned)
    {
        if (names.Length == 0)
        {
            Check(body.SequenceEqual(new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }), $"{step} error body");
            return;
        }

        Check(body.Length >= 8 && ReadUInt16LittleEndian(body) == 9 && ReadUInt16LittleEndian(body[2..]) == HeaderSize + 8 && ReadUInt32LittleEndian(body[4..]) == body.Length - 8, $"{step} output buffer header");
        body = body[8..];
        Check(pinned || body.Length <= budget, $"{step} output limit");

        var namesOnly = infoClass == FileNamesInformation;
        var fixedSize = infoClass switch { FileNamesInformation => 12, FileFullDirectoryInformation => 68, FileBothDirectoryInformation => 94, FileIdBothDirectoryInformation => FileIdBothDirInfoMinSize, _ => FileDirInfoMinSize };
        for (var i = 0; i < names.Length; i++)
        {
            var name = Utf16ToBytes(names[i]);
            var unpadded = fixedSize + name.Length;
            var length = (unpadded + 7) & ~7;
            if (!pinned && i + 1 == names.Length && length > body.Length)
                length = unpadded;

            var next = i + 1 == names.Length ? 0 : length;
            Check(length >= unpadded && body.Length >= length && ReadUInt32LittleEndian(body) == next && (namesOnly || ReadUInt64LittleEndian(body[40..]) == 3) &&
                (infoClass != FileFullDirectoryInformation || ReadUInt32LittleEndian(body[64..]) == 0) &&
                (infoClass != FileBothDirectoryInformation || !body[64..94].ContainsAnyExcept((byte)0)) &&
                ReadUInt32LittleEndian(body[(namesOnly ? 8 : 60)..]) == name.Length &&
                body.Slice(fixedSize, name.Length).SequenceEqual(name) &&
                !body.Slice(unpadded, length - unpadded).ContainsAnyExcept((byte)0), $"{step} record {i} for {names[i]}");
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
