using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using Smb.Client;
using Smb.Wire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestCloseBetweenDirectoryPagesAsync(CancellationToken token)
    {
        foreach (bool readNames in new[] { false, true })
        foreach (uint closeStatus in new[] { StatusSuccess, StatusAccessDenied })
        {
            await using Peer peer = await Peer.CreateAsync(token);
            SmbSession session = await peer.EstablishSessionAsync(token);
            SmbShare share = await peer.CompleteMountAsync(session.MountAsync("fixture", token), token);
            Task<SmbFile> opened = share.OpenAsync("entries", token);
            await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: "entries");
            SmbFile directory = await opened;

            Task<SmbDirectoryReadResult<string>> listing = ReadAsync(3);
            await RespondPageAsync(Peer.FileId, 0, "a.txt", "b.txt");
            await peer.ExpectNoMessageAsync();

            // The first page and CLOSE return no credits. A later TREE_CONNECT allows the next query.
            Task close = directory.CloseAsync(token);
            Message closeRequest = await peer.ReceiveAsync(CmdClose, token);
            var closeFields = new CloseRequest();
            closeFields.Parse(closeRequest.Packet);
            if (closeFields.FileId != Peer.FileId)
                throw new InvalidOperationException("CLOSE did not use the open directory ID.");
            if (closeStatus == StatusSuccess)
            {
                await peer.RespondAsync(closeRequest, Peer.EncodeBody(new CloseResponse().Append), token, creditGrant: 0);
                await close;
            }
            else
            {
                await peer.RespondErrorAsync(closeRequest, closeStatus, token, creditGrant: 0);
                await ExpectPathErrorAsync(close, "close", "entries", error => error is UnauthorizedAccessException
                {
                    InnerException: SmbResponseException { Status: StatusAccessDenied }
                });
            }
            await peer.CompleteMountAsync(session.MountAsync("credit", token), token);

            if (closeStatus == StatusSuccess)
            {
                await peer.RespondErrorAsync(await ReceiveQueryAsync(default), StatusInvalidHandle, token);
                ExpectInvalidHandle(await listing);
                ExpectDirectoryNames(await ReadAsync(1), "a.txt");
                ExpectDirectoryNames(await ReadAsync(1), "b.txt");
                listing = ReadAsync(1);
                await peer.RespondErrorAsync(await ReceiveQueryAsync(default), StatusInvalidHandle, token);
                ExpectInvalidHandle(await listing);
            }
            else
            {
                await RespondPageAsync(Peer.FileId, 1, "c.txt", "d.txt");
                ExpectDirectoryNames(await listing, "a.txt", "b.txt", "c.txt");
                ExpectDirectoryNames(await ReadAsync(1), "d.txt");
                listing = ReadAsync(1);
                await peer.RespondErrorAsync(await ReceiveQueryAsync(Peer.FileId), StatusNoMoreFiles, token);
                ExpectEndOfDirectory(await listing);
                Task retryClose = directory.CloseAsync(token);
                await peer.RespondCloseAsync(token);
                await retryClose;
                ExpectEndOfDirectory(await ReadAsync(1));
                ExpectDirectoryNames(await ReadAsync(0));
            }
            await directory.DisposeAsync();

            void ExpectEndOfDirectory(SmbDirectoryReadResult<string> result)
            {
                if (!ReferenceEquals(result.Error, SmbErrors.EndOfFile) ||
                    (readNames ? result.Entries is not null : result.Entries is not { Count: 0 }))
                    throw new InvalidOperationException("The exhausted listing returned the wrong EOF result.");
            }

            async Task<SmbDirectoryReadResult<string>> ReadAsync(int count)
            {
                if (readNames)
                    return await directory.ReadDirectoryNamesWithResultAsync(count, token);
                var result = await directory.ReadDirectoryWithResultAsync(count, token);
                return new(result.Entries?.Select(static entry => entry.Name).ToArray(), result.Error);
            }

            async Task<Message> ReceiveQueryAsync(WireId expectedId)
            {
                Message query = await peer.ReceiveAsync(CmdQueryDirectory, token);
                var request = new QueryDirectoryRequest();
                request.Parse(query.Packet);
                WireId actualId = request.FileId;
                if (actualId != expectedId)
                    throw new InvalidOperationException($"Expected QUERY_DIRECTORY file ID {Convert.ToHexString(expectedId)}, " +
                        $"received {Convert.ToHexString(actualId)}.");
                return query;
            }

            async Task RespondPageAsync(WireId fileId, ushort creditGrant, params string[] names) =>
                await peer.RespondAsync(await ReceiveQueryAsync(fileId), EncodeDirectoryPage(names), token,
                    creditGrant: creditGrant);
        }

        static void ExpectInvalidHandle(SmbDirectoryReadResult<string> result)
        {
            if (result is not
                {
                    Entries: null,
                    Error: SmbPathException
                    {
                        Operation: "readdir", Path: "entries",
                        InnerException: SmbResponseException { Status: StatusInvalidHandle }
                    }
                })
                throw new InvalidOperationException("The listing must return null entries and readdir STATUS_INVALID_HANDLE.");
        }

        static void ExpectDirectoryNames(SmbDirectoryReadResult<string> result, params string[] expected)
        {
            if (result is not { Entries: { } entries, Error: null } || !entries.SequenceEqual(expected))
                throw new InvalidOperationException($"The directory read must return [{string.Join(", ", expected)}].");
        }
    }

    private static async Task TestDirectoryBufferAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);

        foreach (bool cancelShare in new[] { false, true })
        {
            using var context = new CancellationTokenSource();
            SmbShare view = cancelShare ? share.WithContext(context.Token) : share;
            SmbFile directory = await OpenAsync(view, "entries");
            Task<IReadOnlyList<SmbFileStat>> first = directory.ReadDirectoryAsync(1, token);
            await RespondPageAsync("a.txt", "b.txt", "c.txt", "d.txt");
            ExpectNames((await first).Select(static entry => entry.Name), "a.txt");

            if (cancelShare)
                context.Cancel();
            else
            {
                Task close = directory.CloseAsync(token);
                await peer.RespondCloseAsync(token);
                await close;
            }

            CancellationToken canceled = new(canceled: true);
            foreach (int count in new[] { 1, 4 })
            {
                SmbContextException perCall = await ExpectDirectoryErrorAsync<SmbContextException>(
                    directory.ReadDirectoryAsync(count, canceled), "entries");
                if (perCall.CancellationToken != canceled)
                    throw new InvalidOperationException("A canceled directory read must report the per-call token.");
            }
            ExpectNames(await directory.ReadDirectoryNamesAsync(1, token), "b.txt");

            foreach (int count in new[] { 3, 0 })
            {
                Task pending = count > 0
                    ? directory.ReadDirectoryAsync(count).WaitAsync(token)
                    : directory.ReadDirectoryNamesAsync(count).WaitAsync(token);
                if (cancelShare)
                {
                    SmbContextException error = await ExpectDirectoryErrorAsync<SmbContextException>(pending, "entries");
                    if (error.CancellationToken != context.Token)
                        throw new InvalidOperationException("A directory query must report opening share cancellation.");
                }
                else
                {
                    Message query = await peer.ReceiveAsync(CmdQueryDirectory, token);
                    var request = new QueryDirectoryRequest();
                    request.Parse(query.Packet);
                    if (request.FileId != default)
                        throw new InvalidOperationException("A directory query after close must use a zero file ID.");
                    await peer.RespondErrorAsync(query, StatusInvalidHandle, token);
                    SmbResponseException error = await ExpectDirectoryErrorAsync<SmbResponseException>(pending, "entries");
                    if (error.Status != StatusInvalidHandle)
                        throw new InvalidOperationException("The directory query after close lost the server's status.");
                }
            }

            if (cancelShare)
            {
                var result = await directory.ReadDirectoryNamesWithResultAsync(-1);
                if (result.Entries is not null || result.Error is not SmbPathException
                    {
                        Operation: "readdir", Path: "entries", InnerException: SmbContextException cause
                    } || cause.CancellationToken != context.Token)
                    throw new InvalidOperationException("A page failure must report the opening share's canceled context.");
            }

            ExpectNames((await directory.ReadDirectoryAsync(2, token)).Select(static entry => entry.Name), "c.txt", "d.txt");
            await peer.ExpectNoMessageAsync();
            await DisposeAsync(directory, closeHandle: cancelShare);

            foreach (string path in new[] { "entries", "empty" })
            {
                using var eofContext = new CancellationTokenSource();
                view = cancelShare ? share.WithContext(eofContext.Token) : share;
                directory = await OpenAsync(view, path);
                Task<IReadOnlyList<string>> all = directory.ReadDirectoryNamesAsync(0, token);
                string[] names = path == "entries" ? ["a.txt", "b.txt"] : [];
                if (names.Length != 0)
                    await RespondPageAsync(names);
                Message query = await peer.ReceiveAsync(CmdQueryDirectory, token);
                await peer.RespondErrorAsync(query, StatusNoMoreFiles, token);
                ExpectNames(await all, names);

                if (cancelShare)
                    eofContext.Cancel();
                else
                {
                    Task close = directory.CloseAsync(token);
                    await peer.RespondCloseAsync(token);
                    await close;
                }

                Task<EndOfStreamException> metadataEof = CaptureDirectoryEofAsync(directory.ReadDirectoryAsync(1, token));
                Task<EndOfStreamException> namesEof = CaptureDirectoryEofAsync(directory.ReadDirectoryNamesAsync(1, token));
                EndOfStreamException[] thrown = await Task.WhenAll(metadataEof, namesEof);
                if (ReferenceEquals(thrown[0], thrown[1]) || thrown.Any(error => ReferenceEquals(error, SmbErrors.EndOfFile)))
                    throw new InvalidOperationException("Each throwing directory read must throw its own EOF exception.");

                var end = await directory.ReadDirectoryWithResultAsync(1, token);
                var endNames = await directory.ReadDirectoryNamesWithResultAsync(1, token);
                if (end != new SmbDirectoryReadResult<SmbFileStat>(null, SmbErrors.EndOfFile) ||
                    endNames != new SmbDirectoryReadResult<string>(null, SmbErrors.EndOfFile) || SmbErrors.EndOfFile.StackTrace is not null)
                    throw new InvalidOperationException("Rooted metadata and names must return null entries with unthrown EOF.");
                SmbContextException canceledResult = await ExpectDirectoryErrorAsync<SmbContextException>(
                    directory.ReadDirectoryNamesWithResultAsync(1, canceled), path);
                if (canceledResult.CancellationToken != canceled)
                    throw new InvalidOperationException("A canceled directory result at EOF must report the per-call token.");
                var remaining = await directory.ReadDirectoryNamesWithResultAsync(-1, token);
                if (remaining is not { Entries.Count: 0, Error: null })
                    throw new InvalidOperationException("Reading all names at EOF must return an empty successful result.");
                await peer.ExpectNoMessageAsync();
                await DisposeAsync(directory, closeHandle: cancelShare);
                await ExpectDisposedAsync(directory.ReadDirectoryAsync(0, token));
            }
        }

        SmbFile live = await OpenAsync(share, "entries");
        Task<SmbDirectoryReadResult<string>> more = live.ReadDirectoryNamesWithResultAsync(3, token);
        await RespondPageAsync("b.txt", "a.txt");
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdQueryDirectory, token), StatusAccessDenied, token);
        ExpectDeniedResult(await more);

        Task throwing = live.ReadDirectoryNamesAsync(3, token);
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdQueryDirectory, token), StatusAccessDenied, token);
        UnauthorizedAccessException denied = await ExpectDirectoryErrorAsync<UnauthorizedAccessException>(throwing, "entries");
        if (denied.InnerException is not SmbResponseException { Status: StatusAccessDenied })
            throw new InvalidOperationException("The failed directory query lost the server's status.");

        Task<SmbDirectoryReadResult<SmbFileStat>> pendingMetadata = live.ReadDirectoryWithResultAsync(3, token);
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdQueryDirectory, token), StatusAccessDenied, token);
        ExpectDeniedResult(await pendingMetadata);

        using (var queryCancellation = new CancellationTokenSource())
        {
            Task pending = live.ReadDirectoryWithResultAsync(-1, queryCancellation.Token);
            Message query = await peer.ReceiveAsync(CmdQueryDirectory, token);
            await queryCancellation.CancelAsync();
            SmbContextException canceledQuery = await ExpectDirectoryErrorAsync<SmbContextException>(pending, "entries");
            if (canceledQuery.CancellationToken != queryCancellation.Token)
                throw new InvalidOperationException("A canceled directory query must report the per-call token.");
            await peer.RespondErrorAsync(query, StatusNoMoreFiles, token);
        }

        ExpectNames((await live.ReadDirectoryAsync(1, token)).Select(static entry => entry.Name), "b.txt");
        Task<IReadOnlyList<string>> retry = live.ReadDirectoryNamesAsync(2, token);
        await RespondPageAsync("c.txt", "d.txt");
        ExpectNames(await retry, "a.txt", "c.txt");

        Stream stream = live;
        Task dispose = stream.DisposeAsync().AsTask();
        Message closeRequest = await peer.ReceiveAsync(CmdClose, token);
        Task cached = live.ReadDirectoryNamesWithResultAsync(1, token);
        using var pendingCancellation = new CancellationTokenSource();
        Task canceledRead = live.ReadDirectoryWithResultAsync(1, pendingCancellation.Token);
        if (cached.IsCompleted || canceledRead.IsCompleted)
            throw new InvalidOperationException("A cached read must wait for concurrent stream disposal.");
        await pendingCancellation.CancelAsync();
        SmbContextException canceledWait = await ExpectDirectoryErrorAsync<SmbContextException>(canceledRead, "entries");
        if (canceledWait.CancellationToken != pendingCancellation.Token)
            throw new InvalidOperationException("A canceled directory wait must report the per-call token.");
        await peer.RespondAsync(closeRequest, Peer.EncodeBody(new CloseResponse().Append), token);
        await dispose;
        await ExpectDisposedAsync(cached);
        await peer.ExpectNoMessageAsync();

        foreach (bool cancelShare in new[] { true, false })
        {
            using var cancellation = new CancellationTokenSource();
            Task<IReadOnlyList<SmbFileStat>> listing = cancelShare
                ? share.WithContext(cancellation.Token).ReadDirectoryAsync("entries")
                : share.ReadDirectoryAsync("entries", cancellation.Token);
            await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: "entries");
            await RespondPageAsync(".", "..");
            await RespondPageAsync("\U00010000", ".hidden");
            await RespondPageAsync("\uE000", "a");
            await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdQueryDirectory, token), StatusNoMoreFiles, token);
            Message close = await peer.ReceiveAsync(CmdClose, token);
            cancellation.Cancel();
            if (cancelShare)
                await listing.WaitAsync(token);
            else if (listing.IsCompleted)
                throw new InvalidOperationException("Per-call cancellation interrupted the directory's deferred close.");
            await peer.RespondErrorAsync(close, StatusAccessDenied, token);
            ExpectNames((await listing).Select(static entry => entry.Name), ".hidden", "a", "\uE000", "\U00010000");
        }

        foreach (bool rooted in new[] { false, true })
        {
            Task<IReadOnlyList<SmbFileStat>> failedListing = rooted
                ? share.DirFS("entries").ReadDirectoryAsync(".", token)
                : share.ReadDirectoryAsync("entries", token);
            await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: "entries");
            await RespondPageAsync("z.txt", "é.txt");
            await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdQueryDirectory, token), StatusAccessDenied, token);
            await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdClose, token), StatusInvalidHandle, token);
            UnauthorizedAccessException listingError = await ExpectDirectoryErrorAsync<UnauthorizedAccessException>(
                failedListing, "entries");
            if (listingError.InnerException is not SmbResponseException { Status: StatusAccessDenied })
                throw new InvalidOperationException("The whole-directory read must report the failed query's status.");
        }

        using var globContext = new CancellationTokenSource();
        var glob = share.WithContext(globContext.Token).GlobAsync(@"entries\*.txt");
        await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: "entries");
        await peer.RespondCloseAsync(token);
        await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: "entries");
        await RespondPageAsync("b.txt", "a.txt");
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdQueryDirectory, token), StatusNoMoreFiles, token);
        Message globClose = await peer.ReceiveAsync(CmdClose, token);
        globContext.Cancel();
        ExpectNames(await glob.WaitAsync(token), @"entries\a.txt", @"entries\b.txt");
        await peer.RespondErrorAsync(globClose, StatusAccessDenied, token);

        async Task<SmbFile> OpenAsync(SmbShare view, string path)
        {
            Task<SmbFile> opened = view.DirFS(path).OpenAsync(".", token);
            await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: path);
            return await opened;
        }

        async Task RespondPageAsync(params string[] names)
        {
            Message query = await peer.ReceiveAsync(CmdQueryDirectory, token);
            await peer.RespondAsync(query, EncodeDirectoryPage(names), token);
        }

        async Task DisposeAsync(SmbFile directory, bool closeHandle)
        {
            Task disposal = directory.DisposeAsync().AsTask();
            if (closeHandle)
                await peer.RespondCloseAsync(token);
            await disposal.WaitAsync(token);
        }

        static async Task<EndOfStreamException> CaptureDirectoryEofAsync(Task read)
        {
            try
            {
                await read;
            }
            catch (EndOfStreamException error)
            {
                return error;
            }
            throw new InvalidOperationException("A positive read after known EOF must report end of directory.");
        }

        static void ExpectNames(IEnumerable<string> actual, params string[] expected)
        {
            if (!actual.SequenceEqual(expected))
                throw new InvalidOperationException($"Expected [{string.Join(", ", expected)}], got [{string.Join(", ", actual)}].");
        }

        static void ExpectDeniedResult<T>(SmbDirectoryReadResult<T> result)
        {
            if (result is not
                {
                    Entries: null,
                    Error: SmbPathException
                    {
                        Operation: "readdir", Path: "entries",
                        InnerException: UnauthorizedAccessException
                        {
                            InnerException: SmbResponseException { Status: StatusAccessDenied }
                        }
                    }
                })
                throw new InvalidOperationException("The directory read result must return null entries and the query error.");
        }

        static async Task<T> ExpectDirectoryErrorAsync<T>(Task read, string path) where T : Exception
        {
            try { await read; }
            catch (SmbPathException error) when (error.Operation == "readdir" && error.Path == path && error.InnerException is T cause)
            {
                return cause;
            }
            throw new InvalidOperationException($"Expected readdir {path} to report {typeof(T).Name}.");
        }

        static async Task ExpectDisposedAsync(Task read)
        {
            try { await read; }
            catch (ObjectDisposedException) { return; }
            throw new InvalidOperationException("A disposed stream returned directory entries.");
        }
    }

    private static byte[] EncodeDirectoryPage(string[] names)
    {
        var entries = new ArrayBufferWriter<byte>();
        int previous = -1;
        foreach (string name in names)
        {
            // The peer supplies actual UTF-16LE, including surrogate pairs.
            int offset = entries.WrittenCount;
            int nameBytes = Encoding.Unicode.GetByteCount(name);
            int size = (FileDirInfoMinSize + nameBytes + 7) & ~7;
            Span<byte> record = entries.GetSpan(size)[..size];
            record.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(record[60..], (uint)nameBytes);
            Encoding.Unicode.GetBytes(name, record[FileDirInfoMinSize..]);
            entries.Advance(size);
            if (previous >= 0)
                FileSystemInformation.SetNextEntryOffset(entries, previous, offset);
            previous = offset;
        }
        return ClientResponseWire.EncodeInfo(entries.WrittenMemory);
    }
}
