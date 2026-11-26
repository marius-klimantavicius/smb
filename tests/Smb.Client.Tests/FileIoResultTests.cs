using Smb.Client;
using Smb.Wire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private const uint DiskFull = 0xC000007F;
    private const uint InvalidHandle = 0xC0000008;

    private static async Task TestFileIoResultsAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token, ioLimit: 2);
        Task<SmbFile> open = share.OpenFileAsync("remote.bin", FileMode.Open, FileAccess.ReadWrite, cancellationToken: token);
        await peer.RespondCreateAsync(token);
        SmbFile file = await open;
        file.Position = 7;

        Check(await file.ReadWithResultAsync(Memory<byte>.Empty, token), 0);
        Check(await file.WriteStringWithResultAsync("", token), 0);
        byte[] buffer = [42, 42, 42, 42, 42];
        Memory<byte> window = buffer.AsMemory(1, 3);
        Check(await file.ReadAtWithResultAsync(window, -1, token), -1, error =>
            SmbFileErrors.IsInvalidArgument(error) && error is ArgumentOutOfRangeException { Message: "invalid argument", ParamName: "offset", ActualValue: -1L });
        Check(await file.WriteAtWithResultAsync(ReadOnlyMemory<byte>.Empty, -1, token), -1, error =>
            SmbFileErrors.IsInvalidArgument(error) && error?.Message == $"write {file.Name}: invalid argument" &&
            IsPath(error, file, "write", cause => cause is ArgumentOutOfRangeException { ActualValue: -1L }));
        CheckPosition(7);
        file.Position = long.MinValue;
        Check(await file.ReadWithResultAsync(window, token), -1, error =>
            IsPath(error, file, "read", cause => cause is ArgumentOutOfRangeException { ActualValue: long.MinValue }));
        CheckPosition(long.MaxValue);
        file.Position = -1;
        Check(await file.WriteWithResultAsync(ReadOnlyMemory<byte>.Empty, token), -1, error =>
            IsPath(error, file, "write", cause => cause is ArgumentOutOfRangeException { ActualValue: -1L }));
        CheckPosition(-2);
        file.Position = 7;

        var read = file.ReadWithResultAsync(window, token);
        await peer.RespondErrorAsync(await peer.ReceiveReadAsync(7, 2, token), StatusEndOfFile, token);
        var eof = await read;
        if (eof != new SmbReadResult(0, SmbErrors.EndOfFile) || eof.Error is not EndOfStreamException { Message: "EOF" })
            throw new InvalidOperationException("Sequential READ did not return the shared EOF error.");

        read = file.ReadAtWithResultAsync(window, 17, token);
        await peer.RespondErrorAsync(await peer.ReceiveReadAsync(17, 2, token), StatusEndOfFile, token);
        if (await read != eof)
            throw new InvalidOperationException("Sequential and positional EOF results must compare equal.");

        Stream stream = file;
        var streamRead = stream.ReadAsync(window, token);
        await peer.RespondErrorAsync(await peer.ReceiveReadAsync(7, 2, token), StatusEndOfFile, token);
        if (await streamRead != 0)
            throw new InvalidOperationException("Stream.ReadAsync must report EOF as zero bytes.");
        CheckPosition(7);
        CheckBuffer([42, 42, 42, 42, 42]);

        read = file.ReadAtWithResultAsync(window, 17, token);
        await peer.RespondReadAsync(await peer.ReceiveReadAsync(17, 2, token), [], token);
        Check(await read, 0);
        CheckPosition(7);
        CheckBuffer([42, 42, 42, 42, 42]);

        read = file.ReadWithResultAsync(window, token);
        await peer.RespondReadAsync(await peer.ReceiveReadAsync(7, 2, token), [1], token);
        Check(await read, 1);
        CheckPosition(8);
        CheckBuffer([42, 1, 42, 42, 42]);

        foreach (bool positional in new[] { false, true })
        {
            ulong offset = positional ? 17UL : 8UL;
            read = positional ? file.ReadAtWithResultAsync(window, (long)offset, token) :
                file.ReadWithResultAsync(window, token);
            await peer.RespondReadAsync(await peer.ReceiveReadAsync(offset, 2, token), [2, 3], token);
            await peer.RespondErrorAsync(await peer.ReceiveReadAsync(offset + 2, 1, token), StatusEndOfFile, token);
            Check(await read, 2);
            CheckPosition(10);
            CheckBuffer([42, 2, 3, 42, 42]);

            offset = positional ? 17UL : 10UL;
            read = positional ? file.ReadAtWithResultAsync(window, (long)offset, token) :
                file.ReadWithResultAsync(window, token);
            await peer.RespondReadAsync(await peer.ReceiveReadAsync(offset, 2, token), [4, 5], token);
            await peer.RespondErrorAsync(await peer.ReceiveReadAsync(offset + 2, 1, token), StatusAccessDenied, token);
            Check(await read, 0, error => IsPath(error, file, "read", cause =>
                cause is UnauthorizedAccessException { InnerException: SmbResponseException { Status: StatusAccessDenied } }));
            CheckPosition(10);
            CheckBuffer([42, 4, 5, 42, 42]);
        }

        byte[] writeData = [1, 2, 3];
        var legacyWrite = file.WriteAtAsync(writeData, 17, token);
        await peer.RespondAsync(await ReceiveWrite(17, [1, 2], Peer.FileId), ClientResponseWire.EncodeWrite(0, 0), token);
        await ExpectPathErrorAsync(legacyWrite.AsTask(), "write", file.Name, error => error is SmbInvalidResponseException);
        CheckPosition(10);

        var write = file.WriteAtWithResultAsync(writeData, 17, token);
        await peer.RespondAsync(await ReceiveWrite(17, [1, 2], Peer.FileId), ClientResponseWire.EncodeWrite(0, 0), token);
        await peer.RespondAsync(await ReceiveWrite(17, [1, 2], Peer.FileId), ClientResponseWire.EncodeWrite(1, 0), token);
        await peer.RespondAsync(await ReceiveWrite(18, [2, 3], Peer.FileId), ClientResponseWire.EncodeWrite(2, 0), token);
        Check(await write, 3);
        CheckPosition(10);

        write = file.WriteStringWithResultAsync("éA", token);
        await peer.RespondAsync(await ReceiveWrite(10, [0xc3, 0xa9], Peer.FileId), ClientResponseWire.EncodeWrite(2, 0), token);
        await peer.RespondErrorAsync(await ReceiveWrite(12, [(byte)'A'], Peer.FileId), DiskFull, token);
        Check(await write, -1, error => IsPath(error, file, "write", cause => cause is SmbResponseException { Status: DiskFull }));
        CheckPosition(9);

        Task close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
        await ExpectDisposed(file.ReadAsync(window, token).AsTask());
        await ExpectDisposed(file.WriteAtAsync(writeData, 19, token).AsTask());
        Check(await file.ReadWithResultAsync(Memory<byte>.Empty, token), 0);
        Check(await file.WriteStringWithResultAsync("", token), 0);
        read = file.ReadAtWithResultAsync(window, 19, token);
        await peer.RespondErrorAsync(await ReceiveClosedRead(19), InvalidHandle, token);
        Check(await read, 0, error => IsPath(error, file, "read", cause => cause is SmbResponseException { Status: InvalidHandle }));
        read = file.ReadWithResultAsync(window, token);
        await peer.RespondReadAsync(await ReceiveClosedRead(9), [6], token);
        Check(await read, 1);
        CheckBuffer([42, 6, 5, 42, 42]);
        write = file.WriteAtWithResultAsync(new byte[] { 7 }, 19, token);
        await peer.RespondAsync(await ReceiveWrite(19, [7], default), ClientResponseWire.EncodeWrite(1, 0), token);
        Check(await write, 1);
        write = file.WriteWithResultAsync(new byte[] { 8 }, token);
        await peer.RespondErrorAsync(await ReceiveWrite(10, [8], default), InvalidHandle, token);
        Check(await write, -1, error => IsPath(error, file, "write", cause => cause is SmbResponseException { Status: InvalidHandle }));
        if (await file.SeekAsync(0, SeekOrigin.Current, token) != 9)
            throw new InvalidOperationException("Closed handle I/O returned the wrong sequential position.");

        await file.DisposeAsync();
        await ExpectDisposed(file.ReadWithResultAsync(Memory<byte>.Empty, token).AsTask());
        await ExpectDisposed(file.ReadAtWithResultAsync(window, -1, token).AsTask());
        await ExpectDisposed(file.WriteWithResultAsync(ReadOnlyMemory<byte>.Empty, token).AsTask());
        await ExpectDisposed(file.WriteAtWithResultAsync(new byte[] { 1 }, -1, token).AsTask());
        await ExpectDisposed(file.WriteStringWithResultAsync("", token).AsTask());
        await peer.ExpectNoMessageAsync();

        void CheckPosition(long expected)
        {
            if (file.Position != expected)
                throw new InvalidOperationException($"Expected file position {expected}, got {file.Position}.");
        }

        void CheckBuffer(byte[] expected)
        {
            if (!buffer.AsSpan().SequenceEqual(expected))
                throw new InvalidOperationException($"Expected buffer {Convert.ToHexString(expected)}, got {Convert.ToHexString(buffer)}.");
        }

        async Task<Message> ReceiveClosedRead(ulong expectedOffset)
        {
            Message request = await peer.ReceiveAsync(CmdRead, token);
            ClientReadRequest read = ClientRequestWire.DecodeRead(request.Body.Span);
            if (!read.FileId.Equals(default(WireId)) || read.Offset != expectedOffset || read.Length != 2 || read.MinimumCount != 1)
                throw new InvalidOperationException("Expected a read with the cleared file ID.");
            return request;
        }

        async Task<Message> ReceiveWrite(ulong expectedOffset, byte[] data, WireId id)
        {
            Message request = await peer.ReceiveAsync(CmdWrite, token);
            ClientWriteRequest write = ClientRequestWire.DecodeWrite(request.Body);
            if (!write.FileId.Equals(id) || write.Offset != expectedOffset || !write.Data.Span.SequenceEqual(data))
                throw new InvalidOperationException("Unexpected file ID, offset or data in write request.");
            return request;
        }

        static async Task ExpectDisposed(Task operation)
        {
            try
            {
                await operation;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            throw new InvalidOperationException("Expected a disposed file to reject I/O.");
        }
    }

    private static async Task TestFileReadAtTransportEndAsync(CancellationToken token)
    {
        (byte[] Prefix, bool CleanEof)[] endings =
        [
            ([], true), ([0, 0], false), ([0, 0, 0, 80], true), ([0, 0, 0, 80, 0xfe, 0x53], false)
        ];
        foreach (var (prefix, cleanEof) in endings)
        {
            await using Peer peer = await Peer.CreateAsync(token);
            var share = await peer.MountAsync(token);
            var opening = share.OpenAsync("end.bin", token);
            await peer.RespondCreateAsync(token);
            var file = await opening;
            file.Position = 9;
            byte[] destination = [42];
            var read = file.ReadWithResultAsync(destination, token);
            await peer.ReceiveReadAsync(9, 1, token);
            await peer.EndAfterFramePrefixAsync(prefix, token);
            Check(await read, 0, error => IsPath(error, file, "read", cause =>
                cause is SmbTransportException { Cause: EndOfStreamException eof } &&
                eof.Message == (cleanEof ? "EOF" : "unexpected EOF") &&
                ReferenceEquals(eof, cleanEof ? SmbErrors.EndOfFile : SmbErrors.UnexpectedEndOfFile)));
            if (file.Position != 9 || destination[0] != 42)
                throw new InvalidOperationException("A transport disconnect changed the caller's file data or position.");
        }
    }

    private static async Task TestFileIoResultCancellationAndTransportAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        using var context = new CancellationTokenSource();
        Task<SmbFile> open = share.WithContext(context.Token).OpenAsync("remote.bin");
        await peer.RespondCreateAsync(token);
        SmbFile file = await open;
        file.Position = 5;
        context.Cancel();
        Check(await file.ReadWithResultAsync(Memory<byte>.Empty), 0);
        Check(await file.WriteAtWithResultAsync(ReadOnlyMemory<byte>.Empty, 5), 0);
        byte[] data = [42];
        Check(await file.ReadWithResultAsync(data), 0, error => IsPath(error, file, "read", IsShareCancellation));
        Check(await file.WriteWithResultAsync(data), -1, error => IsPath(error, file, "write", IsShareCancellation));
        await ExpectCanceledAsync(file.ReadAtWithResultAsync(Memory<byte>.Empty, 3, context.Token).AsTask());
        await ExpectCanceledAsync(file.WriteStringWithResultAsync("", context.Token).AsTask());
        if (await file.SeekAsync(0, SeekOrigin.Current, token) != 4 || data[0] != 42)
            throw new InvalidOperationException("Canceled I/O moved the wrong position or modified read memory.");
        Task dispose = file.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(token);
        await dispose;

        open = share.OpenAsync("remote.bin", token);
        await peer.RespondCreateAsync(token);
        file = await open;
        var read = file.ReadWithResultAsync(data, token);
        await peer.ReceiveReadAsync(0, 1, token);
        await peer.CloseTransportAsync();
        Check(await read, 0, error => IsPath(error, file, "read", cause =>
            cause is SmbTransportException { InnerException: EndOfStreamException { Message: "EOF" } eof } &&
            ReferenceEquals(eof, SmbErrors.EndOfFile)));
        if (file.Position != 0 || data[0] != 42)
            throw new InvalidOperationException("Transport EOF changed the read position or buffer.");

        bool IsShareCancellation(Exception? error) =>
            error is SmbContextException { IsTimeout: false } canceled && canceled.CancellationToken == context.Token;
    }

    private static bool IsPath(Exception? error, SmbFile file, string operation, Func<Exception?, bool> checkCause) =>
        error is SmbPathException path && path.Operation == operation && path.Path == file.Name && checkCause(path.InnerException);

    private static void Check(SmbReadResult result, int count, Func<Exception?, bool>? checkError = null) =>
        Check(result.BytesRead, result.Error, count, checkError);

    private static void Check(SmbWriteResult result, int count, Func<Exception?, bool>? checkError = null) =>
        Check(result.BytesWritten, result.Error, count, checkError);

    private static void Check(int actual, Exception? error, int count, Func<Exception?, bool>? checkError)
    {
        if (actual != count || !(checkError?.Invoke(error) ?? (error is null)))
            throw new InvalidOperationException($"Expected I/O count {count}, got {actual} with error {error?.Message}.", error);
    }
}
