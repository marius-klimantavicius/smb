using System.Buffers;
using Smb.Client;
using Smb.Wire;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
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
            SmbContextException perCall = await ExpectDirectoryErrorAsync<SmbContextException>(
                directory.ReadDirectoryAsync(1, canceled), "entries");
            if (perCall.CancellationToken != canceled)
                throw new InvalidOperationException("A canceled cached read must report the per-call token.");
            ExpectNames(await directory.ReadDirectoryNamesAsync(1, token), "b.txt");

            foreach (int count in new[] { 3, 0 })
            {
                Task pending = directory.ReadDirectoryNamesAsync(count).WaitAsync(token);
                if (cancelShare)
                {
                    SmbContextException error = await ExpectDirectoryErrorAsync<SmbContextException>(pending, "entries");
                    if (error.CancellationToken != context.Token)
                        throw new InvalidOperationException("A directory query must report opening share cancellation.");
                }
                else
                    await ExpectDirectoryErrorAsync<ObjectDisposedException>(pending, "entries");
            }

            ExpectNames((await directory.ReadDirectoryAsync(2, token)).Select(static entry => entry.Name), "c.txt", "d.txt");
            await peer.ExpectNoMessageAsync();
            await DisposeAsync(directory, closeHandle: cancelShare);

            using var emptyContext = new CancellationTokenSource();
            view = cancelShare ? share.WithContext(emptyContext.Token) : share;
            directory = await OpenAsync(view, "empty");
            Task<IReadOnlyList<string>> all = directory.ReadDirectoryNamesAsync(0, token);
            Message query = await peer.ReceiveAsync(CmdQueryDirectory, token);
            await peer.RespondErrorAsync(query, StatusNoMoreFiles, token);
            ExpectNames(await all);

            if (cancelShare)
                emptyContext.Cancel();
            else
            {
                Task close = directory.CloseAsync(token);
                await peer.RespondCloseAsync(token);
                await close;
            }

            try
            {
                await directory.ReadDirectoryAsync(1, token);
                throw new InvalidOperationException("A positive read after known EOF must report end of directory.");
            }
            catch (EndOfStreamException)
            {
            }
            ExpectNames(await directory.ReadDirectoryNamesAsync(-1, token));
            await peer.ExpectNoMessageAsync();
            await DisposeAsync(directory, closeHandle: cancelShare);
            await ExpectDisposedAsync(directory.ReadDirectoryAsync(0, token));
        }

        SmbFile live = await OpenAsync(share, "entries");
        Task<IReadOnlyList<string>> more = live.ReadDirectoryNamesAsync(3, token);
        await RespondPageAsync("a.txt", "b.txt");
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdQueryDirectory, token), StatusAccessDenied, token);
        UnauthorizedAccessException denied = await ExpectDirectoryErrorAsync<UnauthorizedAccessException>(more, "entries");
        if (denied.InnerException is not SmbResponseException { Status: StatusAccessDenied })
            throw new InvalidOperationException("The failed directory query lost the server's status.");
        ExpectNames(await live.ReadDirectoryNamesAsync(1, token), "a.txt");

        Stream stream = live;
        Task dispose = stream.DisposeAsync().AsTask();
        Message closeRequest = await peer.ReceiveAsync(CmdClose, token);
        Task cached = live.ReadDirectoryNamesAsync(1, token);
        using var pendingCancellation = new CancellationTokenSource();
        Task canceledRead = live.ReadDirectoryAsync(1, pendingCancellation.Token);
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

        async Task<SmbFile> OpenAsync(SmbShare view, string path)
        {
            Task<SmbFile> opened = view.DirFS(path).OpenAsync(".", token);
            await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: path);
            return await opened;
        }

        async Task RespondPageAsync(params string[] names)
        {
            var entries = new ArrayBufferWriter<byte>();
            int previous = -1;
            foreach (string name in names)
            {
                int offset = AppendFileDirInfo(entries, new Smb.Wire.FileInfo { Name = name });
                if (previous >= 0)
                    SetNextEntryOffset(entries, previous, offset);
                previous = offset;
            }
            Message query = await peer.ReceiveAsync(CmdQueryDirectory, token);
            await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(entries.WrittenMemory), token);
        }

        async Task DisposeAsync(SmbFile directory, bool closeHandle)
        {
            Task disposal = directory.DisposeAsync().AsTask();
            if (closeHandle)
                await peer.RespondCloseAsync(token);
            await disposal.WaitAsync(token);
        }

        static void ExpectNames(IEnumerable<string> actual, params string[] expected)
        {
            if (!actual.SequenceEqual(expected))
                throw new InvalidOperationException($"Expected [{string.Join(", ", expected)}], got [{string.Join(", ", actual)}].");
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
}
