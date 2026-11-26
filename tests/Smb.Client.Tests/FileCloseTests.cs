using System.Runtime.CompilerServices;
using Smb.Client;
using Smb.Wire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestFileCloseDuringReadAsync(CancellationToken token)
    {
        string path = Path.Combine(Path.GetTempPath(), $"smb-file-close-{Guid.NewGuid():N}.bin");
        await using var fixture = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
            bufferSize: 4096, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        const string name = "remote.bin";
        await fixture.WriteAsync(new byte[] { 10, 20, 30, 40, 50 }, token);
        await fixture.FlushAsync(token);
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        byte[] buffer = new byte[2];

        foreach (bool readSucceeds in new[] { true, false })
        {
            SmbFile file = await OpenAsync();
            Task<SmbReadResult> read = file.ReadWithResultAsync(buffer, token).AsTask();
            Message pendingRead = await peer.ReceiveReadAsync(1, 2, token);

            Task close = file.CloseAsync(token);
            await peer.RespondCloseAsync(token);
            await close;
            if (read.IsCompleted || file.CanRead || file.CanSeek)
                throw new InvalidOperationException("CLOSE must clear the handle while the READ reply is held.");

            if (readSucceeds)
            {
                await ReplyWithFileDataAsync(pendingRead, 1);
                Check(await read, 2);
                if (buffer is not [20, 30])
                    throw new InvalidOperationException("The concurrent READ lost the fixture data.");
            }
            else
            {
                await peer.RespondErrorAsync(pendingRead, StatusInvalidHandle, token);
                Check(await read, 0, error => IsInvalidHandle(error, file));
            }

            ulong expectedPosition = readSucceeds ? 3UL : 1UL;
            await CheckPositionAsync(file, (long)expectedPosition);
            read = file.ReadWithResultAsync(buffer, token).AsTask();
            Message closedRead = await peer.ReceiveReadAsync(expectedPosition, 2, token, default(WireId));
            await peer.RespondErrorAsync(closedRead, StatusInvalidHandle, token);
            Check(await read, 0, error => IsInvalidHandle(error, file));
            await CheckPositionAsync(file, (long)expectedPosition);
            await file.DisposeAsync();
        }

        SmbFile retryFile = await OpenAsync();
        Task<int> activeRead = retryFile.ReadAsync(buffer, token).AsTask();
        Message heldRead = await peer.ReceiveReadAsync(1, 2, token);
        Task deniedClose = retryFile.CloseAsync(token);
        Message heldClose = await peer.ReceiveAsync(CmdClose, token);
        using (var cancellation = new CancellationTokenSource())
        {
            Task queuedClose = retryFile.CloseAsync(cancellation.Token);
            Task queuedRead = retryFile.ReadAsync(new byte[2], cancellation.Token).AsTask();
            if (queuedClose.IsCompleted || queuedRead.IsCompleted)
                throw new InvalidOperationException("The second CLOSE and sequential READ must be queued.");
            cancellation.Cancel();
            await ExpectPathErrorAsync(queuedClose, "close", name, IsCallCancellation);
            await ExpectPathErrorAsync(queuedRead, "read", name, IsCallCancellation);

            bool IsCallCancellation(Exception? error) =>
                error is SmbContextException canceled && canceled.CancellationToken == cancellation.Token;
        }

        await peer.RespondCloseAsync(heldClose, token, StatusAccessDenied);
        await ExpectPathErrorAsync(deniedClose, "close", name, error =>
            error is UnauthorizedAccessException { InnerException: SmbResponseException { Status: StatusAccessDenied } });
        if (!retryFile.CanRead || activeRead.IsCompleted)
            throw new InvalidOperationException("The failed and canceled calls changed the open handle or outstanding READ.");
        await ReplyWithFileDataAsync(heldRead, 1);
        if (await activeRead != 2 || buffer is not [20, 30])
            throw new InvalidOperationException("The outstanding stream READ lost the fixture data.");
        await CheckPositionAsync(retryFile, 3);

        Task<int> retryRead = retryFile.ReadAsync(buffer, token).AsTask();
        Message pendingRetry = await peer.ReceiveReadAsync(3, 2, token);
        Stream stream = retryFile;
        Task dispose = stream.DisposeAsync().AsTask();
        Task retryClose = retryFile.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await retryClose;
        if (dispose.IsCompleted || retryRead.IsCompleted)
            throw new InvalidOperationException("Stream disposal must wait for the outstanding READ after CLOSE.");

        await ReplyWithFileDataAsync(pendingRetry, 3);
        if (await retryRead != 2 || buffer is not [40, 50])
            throw new InvalidOperationException("Retrying READ returned the wrong data.");
        await dispose;
        try
        {
            await retryFile.ReadWithResultAsync(Memory<byte>.Empty, token);
            throw new InvalidOperationException("The disposed handle still allows a local READ.");
        }
        catch (ObjectDisposedException)
        {
        }
        Task unmount = share.UnmountAsync(token);
        Message disconnect = await peer.ReceiveDisconnectAsync(token);
        await peer.RespondAsync(disconnect, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await unmount;

        async Task<SmbFile> OpenAsync()
        {
            Task<SmbFile> open = share.OpenAsync(name, token);
            await peer.RespondCreateAsync(token, size: (ulong)fixture.Length, expectedPath: name);
            SmbFile file = await open;
            await file.SeekAsync(1, SeekOrigin.Begin, token);
            return file;
        }

        async Task ReplyWithFileDataAsync(Message request, long offset)
        {
            byte[] data = new byte[2];
            fixture.Position = offset;
            await fixture.ReadExactlyAsync(data, token);
            await peer.RespondReadAsync(request, data, token);
        }

        async Task CheckPositionAsync(SmbFile file, long position)
        {
            if (await file.SeekAsync(0, SeekOrigin.Current, token) != position)
                throw new InvalidOperationException($"Expected sequential position {position} after READ.");
        }

        static bool IsInvalidHandle(Exception? error, SmbFile file) =>
            IsPath(error, file, "read", cause => cause is SmbResponseException { Status: StatusInvalidHandle });
    }

    private static async Task TestCloseBetweenIoChunksAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token, ioLimit: 2);
        foreach (bool closed in new[] { true, false })
        {
            SmbFile reader = await OpenAsync();
            byte[] buffer = "...."u8.ToArray();
            var reading = reader.ReadWithResultAsync(buffer, token);
            Message first = await peer.ReceiveReadAsync(1, 2, token);
            await CloseAsync(reader, closed);
            await peer.RespondReadAsync(first, "bc"u8.ToArray(), token);
            WireId nextId = closed ? default : Peer.FileId;
            Message second = await peer.ReceiveReadAsync(3, 2, token, nextId);
            if (closed)
            {
                await peer.RespondErrorAsync(second, StatusInvalidHandle, token);
                Check(await reading, 0, error => IsPath(error, reader, "read", IsInvalidHandle));
            }
            else
            {
                await peer.RespondReadAsync(second, "de"u8.ToArray(), token);
                Check(await reading, 4);
            }
            if (!buffer.AsSpan().SequenceEqual(closed ? "bc.."u8 : "bcde"u8))
                throw new InvalidOperationException("Chunked READ lost completed bytes.");
            if (await reader.SeekAsync(0, SeekOrigin.Current, token) != (closed ? 1 : 5))
                throw new InvalidOperationException("Unexpected position after chunked READ.");
            if (!closed)
                await CloseAsync(reader, true);
            await reader.DisposeAsync();

            SmbFile writer = await OpenAsync();
            var writing = writer.WriteWithResultAsync("WXYZ"u8.ToArray(), token);
            first = await peer.ReceiveWriteAsync(1, "WX"u8.ToArray(), token);
            await CloseAsync(writer, closed);
            await peer.RespondAsync(first, ClientResponseWire.EncodeWrite(2, 0), token);
            second = await peer.ReceiveWriteAsync(3, "YZ"u8.ToArray(), token, nextId);
            if (closed)
            {
                await peer.RespondErrorAsync(second, StatusInvalidHandle, token);
                Check(await writing, -1, error => IsPath(error, writer, "write", IsInvalidHandle));
            }
            else
            {
                await peer.RespondAsync(second, ClientResponseWire.EncodeWrite(2, 0), token);
                Check(await writing, 4);
            }
            if (await writer.SeekAsync(0, SeekOrigin.Current, token) != (closed ? 0 : 5))
                throw new InvalidOperationException("Unexpected position after chunked WRITE.");
            if (!closed)
                await CloseAsync(writer, true);
            await writer.DisposeAsync();
        }

        // The second positional operation has started but cannot send until the first returns its credit.
        await using SmbFile file = await OpenAsync();
        var active = file.ReadAtWithResultAsync(new byte[1], 0, token);
        Message held = await peer.ReceiveReadAsync(0, 1, token);
        var queued = file.WriteAtWithResultAsync(new byte[] { 1 }, 0, token);
        Task close = file.CloseAsync(token);
        Message closeRequest = await peer.ReceiveAsync(CmdClose, token);
        await peer.RespondAsync(closeRequest, Peer.EncodeBody(new CloseResponse().Append), token, creditGrant: 0);
        await close;
        await peer.RespondReadAsync(held, [1], token);
        Check(await active, 1);
        Message released = await peer.ReceiveWriteAsync(0, [1], token, default(WireId));
        await peer.RespondErrorAsync(released, StatusInvalidHandle, token);
        Check(await queued, -1, error => IsPath(error, file, "write", IsInvalidHandle));

        async Task<SmbFile> OpenAsync()
        {
            var opening = share.OpenFileAsync("chunked", FileMode.Open, FileAccess.ReadWrite, cancellationToken: token);
            await peer.RespondCreateAsync(token);
            SmbFile result = await opening;
            result.Position = 1;
            return result;
        }

        async Task CloseAsync(SmbFile target, bool succeeds)
        {
            Task attempt = target.CloseAsync(token);
            await peer.RespondCloseAsync(token, succeeds ? StatusSuccess : StatusAccessDenied);
            if (succeeds)
                await attempt;
            else
                await ExpectPathErrorAsync(attempt, "close", "chunked", error => error is UnauthorizedAccessException);
        }

        static bool IsInvalidHandle(Exception? cause) => cause is SmbResponseException { Status: StatusInvalidHandle };
    }

    private static async Task TestAbandonedFilesAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);

        foreach (uint? closeStatus in new uint?[] { null, StatusAccessDenied, StatusSuccess })
        {
            WeakReference file = DropFile(peer, share, closeStatus, token);
            while (file.IsAlive)
            {
                token.ThrowIfCancellationRequested();
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
            if (closeStatus != StatusSuccess)
                await peer.RespondCloseAsync(token);
            await peer.ExpectNoMessageAsync();
        }
        GC.KeepAlive(share);
    }

    // Drop the open task, its file result, and any caught CLOSE exception before collecting.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference DropFile(Peer peer, SmbShare share, uint? closeStatus, CancellationToken token)
    {
        Task<SmbFile> open = share.OpenAsync("abandoned.bin", token);
        peer.RespondCreateAsync(token, expectedPath: "abandoned.bin").GetAwaiter().GetResult();
        SmbFile file = open.GetAwaiter().GetResult();
        if (closeStatus is uint status)
        {
            Task close = file.CloseAsync(token);
            peer.RespondCloseAsync(token, status).GetAwaiter().GetResult();
            try
            {
                close.GetAwaiter().GetResult();
            }
            catch (SmbPathException error) when (status == StatusAccessDenied && error.InnerException is UnauthorizedAccessException)
            {
            }
        }
        return new WeakReference(file);
    }

    private static async Task TestFileCloseAsync(CancellationToken token)
    {
        const string name = @"folder\remote.bin";
        CancellationToken canceledToken = new(canceled: true);
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);

        SmbFile file = await OpenAsync(share);
        Stream stream = file;
        Task close = file.CloseAsync(token);
        Task duplicate = file.CloseAsync(token);
        Task dispose = stream.DisposeAsync().AsTask();
        if (duplicate.IsCompleted || dispose.IsCompleted)
            throw new InvalidOperationException("Concurrent close and disposal must wait for the CLOSE reply.");
        await peer.RespondCloseAsync(token);
        await close;
        await ExpectCloseErrorAsync<ObjectDisposedException>(duplicate);
        await ExpectCloseErrorAsync<ObjectDisposedException>(file.CloseAsync(canceledToken));
        await dispose;
        stream.Close();
        stream.Dispose();
        await stream.DisposeAsync();
        if (file.CanRead || file.CanSeek)
            throw new InvalidOperationException("A closed file still reports an open handle.");

        file = await OpenAsync(share);
        close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token, StatusAccessDenied);
        UnauthorizedAccessException denied = await ExpectCloseErrorAsync<UnauthorizedAccessException>(close);
        if (denied.InnerException is not SmbResponseException { Status: StatusAccessDenied } || !file.CanRead)
            throw new InvalidOperationException("A failed CLOSE must report the server status and leave the file open.");
        close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
        await ExpectCloseErrorAsync<ObjectDisposedException>(file.CloseAsync(token));

        file = await OpenAsync(share);
        SmbContextException canceled = await ExpectCloseErrorAsync<SmbContextException>(file.CloseAsync(canceledToken));
        if (canceled.CancellationToken != canceledToken || !file.CanRead)
            throw new InvalidOperationException("A pre-canceled close must leave the file open.");

        using (var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            close = file.CloseAsync(cancellation.Token);
            Message request = await peer.ReceiveAsync(CmdClose, token);
            cancellation.Cancel();
            await ExpectCloseErrorAsync<SmbContextException>(close);
            await peer.RespondErrorAsync(request, StatusAccessDenied, token);
            if (!file.CanRead)
                throw new InvalidOperationException("A canceled CLOSE must leave the local handle open for cleanup.");
        }
        dispose = Task.Run(file.Dispose, token);
        await peer.RespondCloseAsync(token);
        await dispose;
        await file.DisposeAsync();
        await ExpectCloseErrorAsync<ObjectDisposedException>(file.CloseAsync(token));

        using var shareContext = CancellationTokenSource.CreateLinkedTokenSource(token);
        file = await OpenAsync(share.WithContext(shareContext.Token));
        shareContext.Cancel();
        var shareError = await ExpectCloseErrorAsync<SmbContextException>(file.CloseAsync().WaitAsync(token));
        if (shareError.CancellationToken != shareContext.Token || !file.CanRead)
            throw new InvalidOperationException("Explicit CLOSE must retain the canceled share context and the open handle.");
        await peer.ExpectNoMessageAsync();
        dispose = file.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(token);
        await dispose;
        file.Dispose();
        await ExpectCloseErrorAsync<ObjectDisposedException>(file.CloseAsync(token));
        await peer.ExpectNoMessageAsync();

        async Task<SmbFile> OpenAsync(SmbShare view)
        {
            Task<SmbFile> open = view.OpenAsync(name, token);
            await peer.RespondCreateAsync(token, expectedPath: name);
            return await open;
        }

        static async Task<T> ExpectCloseErrorAsync<T>(Task attempt) where T : Exception
        {
            try
            {
                await attempt;
            }
            catch (SmbPathException error) when (error.Operation == "close" && error.Path == name && error.InnerException is T cause)
            {
                if (SmbFileErrors.IsInvalidArgument(error) != (cause is ObjectDisposedException) ||
                    (cause is ObjectDisposedException && error.Message != $"close {name}: invalid argument"))
                    throw new InvalidOperationException("Unexpected classification or message for the close failure.", error);
                return cause;
            }
            throw new InvalidOperationException($"Expected CLOSE to fail with a path error caused by {typeof(T).Name}.");
        }
    }
}
