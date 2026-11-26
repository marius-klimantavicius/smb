using Smb.Client;
using System.Runtime.CompilerServices;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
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
                return cause;
            }
            throw new InvalidOperationException($"Expected CLOSE to fail with a path error caused by {typeof(T).Name}.");
        }
    }
}
