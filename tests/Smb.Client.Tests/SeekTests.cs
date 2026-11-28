using Smb.Client;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

public sealed partial class ResponseBufferTests
{
    private static async Task TestSeekAndSyncAsync(CancellationToken token)
    {
        const string name = "remote.bin";
        const uint fileClosed = 0xC0000128;

        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        using var context = new CancellationTokenSource();
        var open = share.WithContext(context.Token).OpenAsync(name, token);
        await peer.RespondCreateAsync(token);

        var file = await open;
        Stream stream = file;

        var seekEnd = file.SeekAsync(-2, SeekOrigin.End, token);
        await ReplyLengthAsync(await ReceiveLengthQueryAsync(Peer.FileId), length: 12);
        if (await seekEnd != 10 || stream.Position != 10)
            throw new InvalidOperationException("Expected SeekOrigin.End to use the queried length.");

        seekEnd = Task.Run(() => stream.Seek(-4, SeekOrigin.End), token);
        await ReplyLengthAsync(await ReceiveLengthQueryAsync(Peer.FileId), length: 14);
        if (await seekEnd != 10 || stream.Position != 10)
            throw new InvalidOperationException("Expected Stream.Seek to use the queried length.");

        seekEnd = file.SeekAsync(-16, SeekOrigin.End, token);
        await ReplyLengthAsync(await ReceiveLengthQueryAsync(Peer.FileId), length: 14);
        if (await seekEnd != -2)
            throw new InvalidOperationException("Seeking before the beginning lost the negative end-relative position.");

        await ExpectOffsetErrorAsync(file.ReadAsync(new byte[1], token).AsTask(), file, -2, -3, "read");

        var sync = file.SyncAsync();
        await ReplyFlushAsync(await ReceiveFlushAsync(Peer.FileId));
        await sync;
        sync = Task.Run(stream.Flush, token);
        await ReplyFlushAsync(await ReceiveFlushAsync(Peer.FileId));
        await sync;

        await ExpectInvalidOriginAsync(file, token);

        var invalidOrigin = await file.SeekWithResultAsync(50, (SeekOrigin)3, token);
        if (!SmbFileErrors.IsInvalidArgument(invalidOrigin.Error) || invalidOrigin.Error?.Message != $"seek {name}: invalid argument")
            throw new InvalidOperationException($"Unexpected standalone seek error text: {invalidOrigin.Error?.Message}");

        if (SmbFileErrors.IsInvalidArgument(null) || SmbFileErrors.IsInvalidArgument(new ArgumentOutOfRangeException("origin")) ||
            SmbFileErrors.IsInvalidArgument(new SmbPathException("seek", name, new SmbResponseException(StatusInvalidParameter))))
        {
            throw new InvalidOperationException("An unrelated exception matched the local invalid-argument error.");
        }

        if (invalidOrigin.Position != -1 || invalidOrigin.Error is not { Operation: "seek", Path: name, InnerException: ArgumentOutOfRangeException { ParamName: "origin" } })
            throw new InvalidOperationException("Invalid seek origin lost its position or path error.");

        try
        {
            stream.Seek(50, (SeekOrigin)3);
            throw new InvalidOperationException("Stream.Seek accepted an invalid origin.");
        }
        catch (ArgumentOutOfRangeException error) when (error.ParamName == "origin")
        {
        }

        if (stream.Position != -3)
            throw new InvalidOperationException("An invalid seek origin changed the open file position.");

        var close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
        if (await file.SeekAsync(5, SeekOrigin.Begin, token) != 5 || await file.SeekAsync(-2, SeekOrigin.Current, token) != 3)
            throw new InvalidOperationException("Expected local seeks to update the position after close.");

        seekEnd = file.SeekAsync(-2, SeekOrigin.End, token);
        await peer.RespondErrorAsync(await ReceiveLengthQueryAsync(default), StatusInvalidHandle, token);
        await ExpectPathErrorAsync(seekEnd, "seek", name, error => error is SmbResponseException { Status: StatusInvalidHandle });
        if (await file.SeekAsync(0, SeekOrigin.Current, token) != 3)
            throw new InvalidOperationException("The failed end-relative seek changed the position.");

        seekEnd = file.SeekAsync(-2, SeekOrigin.End, token);
        await ReplyLengthAsync(await ReceiveLengthQueryAsync(default), length: 24);
        if (await seekEnd != 22)
            throw new InvalidOperationException("The end-relative seek after close did not use the peer's length.");

        sync = file.SyncAsync(token);
        await ReplyFlushAsync(await ReceiveFlushAsync(default));
        await sync;
        sync = file.SyncAsync(token);
        await peer.RespondErrorAsync(await ReceiveFlushAsync(default), fileClosed, token);
        await ExpectPathErrorAsync(sync, "sync", name, error => error is SmbResponseException { Status: fileClosed });
        if (await file.SeekAsync(0, SeekOrigin.Current, token) != 22)
            throw new InvalidOperationException("Sync changed the position.");

        using var perCall = new CancellationTokenSource();
        seekEnd = file.SeekAsync(-2, SeekOrigin.End, perCall.Token);

        var query = await ReceiveLengthQueryAsync(default);
        perCall.Cancel();
        await ExpectPathErrorAsync(seekEnd, "seek", name, IsCancellation);
        await ReplyLengthAsync(query, length: 30);
        await ExpectPathErrorAsync(file.SyncAsync(perCall.Token), "sync", name, IsCancellation);

        open = share.WithContext(context.Token).OpenAsync(name, token);
        await peer.RespondCreateAsync(token);

        var live = await open;
        sync = file.SyncAsync(token);

        var flush = await ReceiveFlushAsync(default);
        context.Cancel();
        await ExpectPathErrorAsync(sync, "sync", name, IsCancellation);
        await ReplyFlushAsync(flush);
        await ExpectPathErrorAsync(file.SeekAsync(0, SeekOrigin.End, token), "seek", name, IsCancellation);
        await ExpectPathErrorAsync(file.SyncAsync(), "sync", name, IsCancellation);
        if (await live.SeekAsync(5, SeekOrigin.Begin, token) != 5 || await live.SeekAsync(-2, SeekOrigin.Current, token) != 3)
            throw new InvalidOperationException("Expected local seeks to work on an open file with a canceled share context.");

        await ExpectCanceledAsync(live.SeekAsync(0, SeekOrigin.End, token));

        var canceledEnd = await live.SeekWithResultAsync(0, SeekOrigin.End, token);
        if (canceledEnd.Position != -1 || !IsCancellation(canceledEnd.Error?.InnerException) || await live.SeekAsync(0, SeekOrigin.Current, token) != 3)
            throw new InvalidOperationException("Canceled end-relative seek lost its error or moved the file position.");

        await ExpectCanceledAsync(live.SeekWithResultAsync(0, SeekOrigin.Begin, perCall.Token));

        Stream liveStream = live;
        liveStream.Position = 5;
        if (liveStream.Seek(-7, SeekOrigin.Current) != -2 || liveStream.Position != -2)
            throw new InvalidOperationException("A local Stream seek lost its position after cancellation.");

        try
        {
            liveStream.Seek(1, (SeekOrigin)3);
            throw new InvalidOperationException("A canceled opening share hid an invalid Stream seek origin.");
        }
        catch (ArgumentOutOfRangeException error) when (error.ParamName == "origin")
        {
        }

        await ExpectOffsetErrorAsync(live.ReadAsync(new byte[1], token).AsTask(), live, -2, -3, "read");
        try
        {
            liveStream.Seek(0, SeekOrigin.End);
            throw new InvalidOperationException("Expected an end-relative Stream seek to honor share cancellation.");
        }
        catch (SmbPathException error) when (error.Operation == "seek" && IsCancellation(error.InnerException))
        {
        }

        if (liveStream.Position != -3)
            throw new InvalidOperationException("The failed end-relative Stream seek changed the position.");

        await ExpectInvalidOriginAsync(file, token);
        await ExpectCanceledAsync(file.SeekAsync(50, SeekOrigin.Begin, context.Token));
        if (await file.SeekAsync(0, SeekOrigin.Current, token) != 22 || await file.SeekAsync(-2, SeekOrigin.Begin, token) != -2)
            throw new InvalidOperationException("Expected local seeks to work with a canceled share context.");

        if (stream.CanSeek)
            throw new InvalidOperationException("A closed Stream reported that it could seek.");

        ExpectDisposed(() => stream.Seek(5, SeekOrigin.Begin));
        ExpectDisposed(() => stream.Seek(5, SeekOrigin.End));
        ExpectDisposed(() => _ = stream.Position);
        ExpectDisposed(() => stream.Position = 5);
        ExpectDisposed(stream.Flush);
        await ExpectDisposedAsync(stream.FlushAsync());
        await ExpectDisposedAsync(stream.FlushAsync(token));

        await stream.DisposeAsync();
        await ExpectDisposedAsync(file.SeekAsync(0, SeekOrigin.Begin, token));
        await ExpectDisposedAsync(file.SeekAsync(0, SeekOrigin.Current, token));
        await ExpectDisposedAsync(file.SeekAsync(0, SeekOrigin.End, token));
        await ExpectDisposedAsync(file.SeekWithResultAsync(0, SeekOrigin.End, token));
        await ExpectDisposedAsync(file.SyncAsync(token));

        close = live.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(token);
        await close;
        await peer.ExpectNoMessageAsync();

        async Task<Message> ReceiveLengthQueryAsync(WireId id)
        {
            var query = await peer.ReceiveAsync(CmdQueryInfo, token);
            var fields = ClientRequestWire.DecodeQueryInfo(query.Body);
            if (!fields.FileId.Equals(id) || fields is not { InfoType: InfoFile, FileInfoClass: FileStandardInfoClass, OutputBufferLength: 24, InputBufferLength: 0, InputBufferOffset: 0, AdditionalInformation: 0, Flags: 0 })
                throw new InvalidOperationException("Unexpected file length query for SeekOrigin.End.");

            return query;
        }

        Task ReplyLengthAsync(Message query, ulong length)
        {
            var information = new byte[24];
            Put64(information.AsSpan(8), length);
            return peer.RespondAsync(query, ClientResponseWire.EncodeInfo(information), token);
        }

        async Task<Message> ReceiveFlushAsync(WireId id)
        {
            var flush = await peer.ReceiveAsync(CmdFlush, token);
            if (!ClientRequestWire.DecodeFlush(flush.Body.Span).Equals(id) || flush.Body.Length != 24 || U16(flush.Body.Span[2..]) != 0 || U32(flush.Body.Span[4..]) != 0)
                throw new InvalidOperationException("Unexpected FLUSH request.");

            return flush;
        }

        Task ReplyFlushAsync(Message flush) => peer.RespondAsync(flush, ClientResponseWire.EncodeEmpty(CmdFlush), token);

        static bool IsCancellation(Exception? error) => error is SmbContextException { IsTimeout: false } cancellation && cancellation.CancellationToken.IsCancellationRequested;

        static async Task ExpectInvalidOriginAsync(SmbFile file, CancellationToken token)
        {
            try
            {
                await file.SeekAsync(50, (SeekOrigin)3, token);
            }
            catch (SmbPathException error) when (error.Operation == "seek" && error.Path == file.Name && error.InnerException is ArgumentOutOfRangeException { ParamName: "origin" })
            {
                return;
            }

            throw new InvalidOperationException("Expected a seek path error for an invalid origin.");
        }

        static void ExpectDisposed(Action action)
        {
            try
            {
                action();
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            throw new InvalidOperationException("Expected ObjectDisposedException for a closed Stream.");
        }

        static async Task ExpectDisposedAsync(Task attempt)
        {
            try
            {
                await attempt;
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            throw new InvalidOperationException("Expected ObjectDisposedException for a closed Stream.");
        }
    }
}
