using Smb.Client;

internal static partial class ResponseBufferTests
{
    private static async Task TestNegativeOffsetIoAsync(CancellationToken token)
    {
        const string name = "remote.bin";
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        Task<SmbFile> open = share.OpenFileAsync(name, FileMode.Open, FileAccess.ReadWrite, cancellationToken: token);
        await peer.RespondCreateAsync(token);
        SmbFile file = await open;

        foreach ((long offset, long next) in new[] { (-2L, -3L), (long.MinValue, long.MaxValue) })
        {
            foreach (byte[] buffer in new byte[][] { [], [1] })
            {
                file.Seek(offset, SeekOrigin.Begin);
                await ExpectOffsetErrorAsync(file.ReadAtAsync(buffer, offset, token).AsTask(), file, offset, offset);
                await ExpectOffsetErrorAsync(file.WriteAtAsync(buffer, offset, token).AsTask(), file, offset, offset, "write");
                await ExpectOffsetErrorAsync(file.ReadAsync(buffer, token).AsTask(), file, offset, next, "read");

                file.Seek(offset, SeekOrigin.Begin);
                await ExpectOffsetErrorAsync(file.WriteAsync(buffer, token).AsTask(), file, offset, next, "write");
            }

            foreach (string value in new[] { "", "a" })
            {
                file.Seek(offset, SeekOrigin.Begin);
                await ExpectOffsetErrorAsync(file.WriteStringAsync(value, token), file, offset, next, "write");
            }
        }

        file.Seek(-2, SeekOrigin.Begin);
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await ExpectCanceledAsync(file.ReadAsync(new byte[1], canceled.Token).AsTask());
        await ExpectCanceledAsync(file.WriteAsync(new byte[1], canceled.Token).AsTask());
        if (file.Position != -2)
            throw new InvalidOperationException("A canceled sequential operation changed the file position.");

        Task close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
    }

    private static async Task ExpectOffsetErrorAsync(Task task, SmbFile file, long offset, long position,
        string? operation = null)
    {
        Exception? cause;
        try
        {
            await task;
            throw new InvalidOperationException("Expected a negative file offset to fail.");
        }
        catch (ArgumentOutOfRangeException error) when (operation is null)
        {
            cause = error;
        }
        catch (SmbPathException error) when (error.Operation == operation && error.Path == file.Name)
        {
            cause = error.InnerException;
        }

        if (cause is not ArgumentOutOfRangeException { ParamName: "offset", ActualValue: long actual } || actual != offset)
            throw new InvalidOperationException($"Expected an argument error identifying file offset {offset}.", cause);
        if (file.Position != position)
            throw new InvalidOperationException($"Expected position {position} after rejecting offset {offset}, got {file.Position}.");
    }
}
