using Smb.Client;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestSeekAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        using var context = new CancellationTokenSource();
        Task<SmbFile> open = share.WithContext(context.Token).OpenAsync("remote.bin", token);
        await peer.RespondCreateAsync(token);
        SmbFile file = await open;
        Stream stream = file;

        Task<long> seekEnd = file.SeekAsync(-2, SeekOrigin.End, token);
        Message query = await peer.ReceiveAsync(CmdQueryInfo, token);
        ClientQueryInfoRequest fields = ClientRequestWire.DecodeQueryInfo(query.Body);
        if (fields.InfoType != InfoFile || fields.FileInfoClass != FileStandardInfoClass || fields.OutputBufferLength != 24)
            throw new InvalidOperationException("Expected a file length query for SeekOrigin.End.");
        byte[] information = new byte[24];
        Put64(information.AsSpan(8), 12);
        await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(information), token);
        if (await seekEnd != 10 || stream.Position != 10)
            throw new InvalidOperationException("Expected SeekOrigin.End to use the queried length.");

        await ExpectInvalidOriginAsync(file, token);
        try
        {
            stream.Seek(50, (SeekOrigin)3);
            throw new InvalidOperationException("Stream.Seek accepted an invalid origin.");
        }
        catch (ArgumentOutOfRangeException error) when (error.ParamName == "origin") { }
        if (stream.Position != 10)
            throw new InvalidOperationException("An invalid seek origin changed the open file position.");

        Task close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
        if (await file.SeekAsync(5, SeekOrigin.Begin, token) != 5 ||
            await file.SeekAsync(-2, SeekOrigin.Current, token) != 3)
            throw new InvalidOperationException("Expected local seeks to update the position after close.");

        try
        {
            await file.SeekAsync(0, SeekOrigin.End, token);
            throw new InvalidOperationException("Expected a closed handle to reject SeekOrigin.End.");
        }
        catch (ObjectDisposedException)
        {
        }

        open = share.WithContext(context.Token).OpenAsync("remote.bin", token);
        await peer.RespondCreateAsync(token);
        SmbFile live = await open;
        context.Cancel();
        if (await live.SeekAsync(5, SeekOrigin.Begin, token) != 5 ||
            await live.SeekAsync(-2, SeekOrigin.Current, token) != 3)
            throw new InvalidOperationException("Expected local seeks to work on an open file with a canceled share context.");
        await ExpectCanceledAsync(live.SeekAsync(0, SeekOrigin.End, token));

        await ExpectInvalidOriginAsync(file, token);
        await ExpectCanceledAsync(file.SeekAsync(50, SeekOrigin.Begin, context.Token));
        if (await file.SeekAsync(0, SeekOrigin.Current, token) != 3 ||
            await file.SeekAsync(-2, SeekOrigin.Begin, token) != -2)
            throw new InvalidOperationException("Expected local seeks to work with a canceled share context.");

        if (stream.CanSeek)
            throw new InvalidOperationException("A closed Stream reported that it could seek.");
        ExpectDisposed(() => stream.Seek(5, SeekOrigin.Begin));
        ExpectDisposed(() => _ = stream.Position);
        ExpectDisposed(() => stream.Position = 5);

        close = live.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(token);
        await close;
        await peer.ExpectNoMessageAsync();

        static async Task ExpectInvalidOriginAsync(SmbFile file, CancellationToken token)
        {
            try { await file.SeekAsync(50, (SeekOrigin)3, token); }
            catch (SmbPathException error) when (error.Operation == "seek" && error.Path == file.Name &&
                error.InnerException is ArgumentOutOfRangeException { ParamName: "origin" }) { return; }
            throw new InvalidOperationException("Expected a seek path error for an invalid origin.");
        }

        static void ExpectDisposed(Action action)
        {
            try { action(); }
            catch (ObjectDisposedException) { return; }
            throw new InvalidOperationException("Expected ObjectDisposedException for a closed Stream.");
        }
    }
}
