using System.Runtime.CompilerServices;
using Smb.Client;
using Smb.Wire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestFileCloseDuringReadAsync(CancellationToken token)
    {
        var path = Path.Combine(Path.GetTempPath(), $"smb-file-close-{Guid.NewGuid():N}.bin");
        await using var fixture = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
            bufferSize: 4096, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        const string name = "remote.bin";
        await fixture.WriteAsync(new byte[] { 10, 20, 30, 40, 50 }, token);
        await fixture.FlushAsync(token);
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        var buffer = new byte[2];

        foreach (var readSucceeds in new[] { true, false })
        {
            var file = await OpenAsync();
            var read = file.ReadWithResultAsync(buffer, token).AsTask();
            var pendingRead = await peer.ReceiveReadAsync(1, 2, token);

            var close = file.CloseAsync(token);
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

            var expectedPosition = readSucceeds ? 3UL : 1UL;
            await CheckPositionAsync(file, (long)expectedPosition);
            read = file.ReadWithResultAsync(buffer, token).AsTask();
            var closedRead = await peer.ReceiveReadAsync(expectedPosition, 2, token, default(WireId));
            await peer.RespondErrorAsync(closedRead, StatusInvalidHandle, token);
            Check(await read, 0, error => IsInvalidHandle(error, file));
            await CheckPositionAsync(file, (long)expectedPosition);
            await file.DisposeAsync();
        }

        var retryFile = await OpenAsync();
        var activeRead = retryFile.ReadAsync(buffer, token).AsTask();
        var heldRead = await peer.ReceiveReadAsync(1, 2, token);
        var deniedClose = retryFile.CloseAsync(token);
        var heldClose = await peer.ReceiveAsync(CmdClose, token);
        using (var cancellation = new CancellationTokenSource())
        {
            var queuedClose = retryFile.CloseAsync(cancellation.Token);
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

        var retryRead = retryFile.ReadAsync(buffer, token).AsTask();
        var pendingRetry = await peer.ReceiveReadAsync(3, 2, token);
        Stream stream = retryFile;
        var dispose = stream.DisposeAsync().AsTask();
        var retryClose = retryFile.CloseAsync(token);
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
        var unmount = share.UnmountAsync(token);
        var disconnect = await peer.ReceiveDisconnectAsync(token);
        await peer.RespondAsync(disconnect, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await unmount;

        async Task<SmbFile> OpenAsync()
        {
            var open = share.OpenAsync(name, token);
            await peer.RespondCreateAsync(token, size: (ulong)fixture.Length, expectedPath: name);
            var file = await open;
            await file.SeekAsync(1, SeekOrigin.Begin, token);
            return file;
        }

        async Task ReplyWithFileDataAsync(Message request, long offset)
        {
            var data = new byte[2];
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
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token, ioLimit: 2);
        foreach (var closed in new[] { true, false })
        {
            var reader = await OpenAsync();
            var buffer = "...."u8.ToArray();
            var reading = reader.ReadWithResultAsync(buffer, token);
            var first = await peer.ReceiveReadAsync(1, 2, token);
            await CloseAsync(reader, closed);
            await peer.RespondReadAsync(first, "bc"u8.ToArray(), token);
            var nextId = closed ? default : Peer.FileId;
            var second = await peer.ReceiveReadAsync(3, 2, token, nextId);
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

            var writer = await OpenAsync();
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
        await using var file = await OpenAsync();
        var active = file.ReadAtWithResultAsync(new byte[1], 0, token);
        var held = await peer.ReceiveReadAsync(0, 1, token);
        var queued = file.WriteAtWithResultAsync(new byte[] { 1 }, 0, token);
        var close = file.CloseAsync(token);
        var closeRequest = await peer.ReceiveAsync(CmdClose, token);
        await peer.RespondAsync(closeRequest, Peer.EncodeBody(new CloseResponse().Append), token, creditGrant: 0);
        await close;
        await peer.RespondReadAsync(held, [1], token);
        Check(await active, 1);
        var released = await peer.ReceiveWriteAsync(0, [1], token, default(WireId));
        await peer.RespondErrorAsync(released, StatusInvalidHandle, token);
        Check(await queued, -1, error => IsPath(error, file, "write", IsInvalidHandle));

        async Task<SmbFile> OpenAsync()
        {
            var opening = share.OpenFileAsync("chunked", FileMode.Open, FileAccess.ReadWrite, cancellationToken: token);
            await peer.RespondCreateAsync(token);
            var result = await opening;
            result.Position = 1;
            return result;
        }

        async Task CloseAsync(SmbFile target, bool succeeds)
        {
            var attempt = target.CloseAsync(token);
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
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);

        foreach (var closeStatus in new uint?[] { null, StatusAccessDenied, StatusSuccess })
        {
            var file = DropFile(peer, share, closeStatus, token);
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
        var open = share.OpenAsync("abandoned.bin", token);
        peer.RespondCreateAsync(token, expectedPath: "abandoned.bin").GetAwaiter().GetResult();
        var file = open.GetAwaiter().GetResult();
        if (closeStatus is uint status)
        {
            var close = file.CloseAsync(token);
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
        CancellationToken canceledToken = new CancellationToken(canceled: true);
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);

        var file = await OpenAsync(share);
        Stream stream = file;
        var close = file.CloseAsync(token);
        var duplicate = file.CloseAsync(token);
        var dispose = stream.DisposeAsync().AsTask();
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
        var denied = await ExpectCloseErrorAsync<UnauthorizedAccessException>(close);
        if (denied.InnerException is not SmbResponseException { Status: StatusAccessDenied } || !file.CanRead)
            throw new InvalidOperationException("A failed CLOSE must report the server status and leave the file open.");
        close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
        await ExpectCloseErrorAsync<ObjectDisposedException>(file.CloseAsync(token));

        file = await OpenAsync(share);
        var canceled = await ExpectCloseErrorAsync<SmbContextException>(file.CloseAsync(canceledToken));
        if (canceled.CancellationToken != canceledToken || !file.CanRead)
            throw new InvalidOperationException("A pre-canceled close must leave the file open.");

        using (var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            close = file.CloseAsync(cancellation.Token);
            var request = await peer.ReceiveAsync(CmdClose, token);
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
            var open = view.OpenAsync(name, token);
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
