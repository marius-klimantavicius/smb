using Smb.Client;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private const int CopyReadSize = 4;
    private static readonly byte[] CopyData = "this is a partial read test data"u8.ToArray();
    private static readonly WireId CopyDestinationId = new([3, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]);

    private static async Task TestCrossConnectionCopyAsync(CancellationToken token)
    {
        const int sourceStart = 2;
        const int destinationStart = 3;
        byte[] sourceData = "--abcdefghijklm"u8.ToArray();
        await using Peer left = await Peer.CreateAsync(token);
        await using Peer right = await Peer.CreateAsync(token);
        SmbShare leftShare = await left.MountAsync(token, ioLimit: 5, writeLimit: 7);
        SmbShare rightShare = await right.MountAsync(token, ioLimit: 4, writeLimit: 3);

        await CopyAsync(left, leftShare, right, rightShare, readFrom: false);
        await CopyAsync(right, rightShare, left, leftShare, readFrom: true);

        async Task CopyAsync(Peer reader, SmbShare sourceShare, Peer writer, SmbShare destinationShare, bool readFrom)
        {
            SmbFile source = await OpenCopyFileAsync(reader, sourceShare, "source.bin", Peer.FileId, token);
            SmbFile destination = await OpenCopyFileAsync(writer, destinationShare, "destination.bin", CopyDestinationId, token);
            await source.SeekAsync(sourceStart, SeekOrigin.Begin, token);
            await destination.SeekAsync(destinationStart, SeekOrigin.Begin, token);
            Task<SmbCopyResult> copy = readFrom
                ? destination.ReadFromWithResultAsync(source, token)
                : source.WriteToWithResultAsync(destination, token);

            async Task ReadAsync(int offset, uint size)
            {
                Message request = await reader.ReceiveReadAsync((ulong)offset, size, token);
                if (offset == sourceData.Length)
                    await reader.RespondErrorAsync(request, StatusEndOfFile, token);
                else
                    await reader.RespondReadAsync(request, sourceData[offset..Math.Min(offset + (int)size, sourceData.Length)], token);
            }

            async Task WriteAsync(int offset, byte[] data)
            {
                Message request = await writer.ReceiveWriteAsync((ulong)offset, data, token, CopyDestinationId);
                await writer.RespondAsync(request, ClientResponseWire.EncodeWrite((uint)data.Length, 0), token);
            }

            if (readFrom)
            {
                // The destination's seven-byte buffer spans two source READs per window.
                await ReadAsync(2, 4);
                await ReadAsync(6, 3);
                await WriteAsync(3, "abcdefg"u8.ToArray());
                await ReadAsync(9, 4);
                await ReadAsync(13, 3); // Two bytes remain.
                await WriteAsync(10, "hijklm"u8.ToArray());
                await ReadAsync(15, 4);
            }
            else
            {
                // The source's five-byte buffer takes two destination WRITEs per full window.
                await ReadAsync(2, 5);
                await WriteAsync(3, "abc"u8.ToArray());
                await WriteAsync(6, "de"u8.ToArray());
                await ReadAsync(7, 5);
                await WriteAsync(8, "fgh"u8.ToArray());
                await WriteAsync(11, "ij"u8.ToArray());
                await ReadAsync(12, 5); // Three bytes remain.
                await WriteAsync(13, "klm"u8.ToArray());
                await ReadAsync(15, 5);
            }

            CheckCopyResult(await copy, 13, null);
            CheckCopyPosition(source, 15);
            CheckCopyPosition(destination, 16);
            await DisposeCopyFileAsync(reader, source, Peer.FileId, token);
            await DisposeCopyFileAsync(writer, destination, CopyDestinationId, token);
        }
    }

    private static async Task TestCopyResultsAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        Task<SmbFile> open = share.OpenFileAsync("copy-source.bin", FileMode.Open, FileAccess.ReadWrite,
            cancellationToken: token);
        await peer.RespondCreateAsync(token, size: (ulong)CopyData.Length);
        SmbFile file = await open;
        var readError = new IOException("copy source failed");
        var writeError = new IOException("copy destination failed");

        byte[] prefix = CopyData[..(2 * CopyReadSize)];
        Task<int> write = file.WriteStringAsync("this", token);
        await RespondToCopyWritesAsync(peer, prefix[..CopyReadSize], token);
        CheckCopyCount(await write, CopyReadSize);
        CheckCopyPosition(file, CopyReadSize);

        file.Position = 0;
        byte[] buffer = new byte[CreditAccount.PayloadPerCredit];
        ValueTask<int> read = file.ReadAsync(buffer.AsMemory(), token);
        await RespondToCopyReadsAsync(peer, CopyReadSize, token);
        CheckCopyCount(await read, CopyReadSize);
        CheckCopyBytes(buffer.AsSpan(0, CopyReadSize), prefix.AsSpan(0, CopyReadSize));
        CheckCopyPosition(file, CopyReadSize);

        await TestCopyWithEmptyRepliesAsync(file, peer, token);
        await TestStreamCopyThroughEofAsync(file, peer, token);
        await TestIndependentStreamCancellationAsync(file, peer, token);
        await TestCountedCopiesAsync(file, peer, token);

        file.Position = 0;
        using (var source = new ShortCopyReader(CopyData))
        {
            Task<SmbCopyResult> copy = file.ReadFromWithResultAsync(source, token);
            await RespondToCopyWritesAsync(peer, CopyData, token);
            CheckCopyResult(await copy, CopyData.Length, null);
            CheckCopyPosition(file, CopyData.Length);
        }

        foreach (bool useResult in new[] { true, false })
        {
            file.Position = 0;
            using var source = new ShortCopyReader(prefix, readError);
            Task copy = useResult ? file.ReadFromWithResultAsync(source, token) : file.ReadFromAsync(source, token);
            await RespondToCopyWritesAsync(peer, prefix, token);
            if (copy is Task<SmbCopyResult> result)
                CheckCopyResult(await result, prefix.Length, readError);
            else
                await ExpectCopyErrorAsync(copy, readError);
            CheckCopyPosition(file, prefix.Length);
        }

        file.Position = 0;
        using (var destination = new MemoryStream())
        {
            Task<SmbCopyResult> copy = file.WriteToWithResultAsync(destination, token);
            await RespondToCopyReadsAsync(peer, CopyData.Length, token);
            Message eof = await peer.ReceiveReadAsync((ulong)CopyData.Length, CreditAccount.PayloadPerCredit, token);
            await peer.RespondErrorAsync(eof, StatusEndOfFile, token);
            CheckCopyResult(await copy, CopyData.Length, null);
            CheckCopyPosition(file, CopyData.Length);
            CheckCopyBytes(destination.ToArray(), CopyData);
        }

        Func<Stream, Task>[] copyOperations =
        [
            destination => file.WriteToWithResultAsync(destination, token),
            destination => file.WriteToAsync(destination, token),
            destination => file.CopyToAsync(destination, CreditAccount.PayloadPerCredit, token)
        ];
        foreach (Func<Stream, Task> copyTo in copyOperations)
        {
            file.Position = 0;
            using var destination = new FailingCopyWriter(writeError);
            Task copy = copyTo(destination);
            await RespondToCopyReadsAsync(peer, prefix.Length, token);
            if (copy is Task<SmbCopyResult> result)
                CheckCopyResult(await result, CopyReadSize, writeError);
            else
                await ExpectCopyErrorAsync(copy, writeError);
            CheckCopyPosition(file, prefix.Length);
            CheckCopyBytes(destination.ToArray(), prefix.AsSpan(0, CopyReadSize));
        }

        using var canceledSource = new ShortCopyReader(CopyData);
        Task canceled = file.ReadFromWithResultAsync(canceledSource, new CancellationToken(true));
        try { await canceled; }
        catch (OperationCanceledException) when (canceled.IsCanceled) { }
        if (!canceled.IsCanceled)
            throw new InvalidOperationException("Expected the ordinary stream cancellation to cancel the copy task.");

        await ExpectCanceledAsync(file.WriteToWithResultAsync(Stream.Null, new CancellationToken(true)));

        await TestServerCopyResultAsync(peer, share, file, token);
        Task close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;

        await TestCopiesAfterCloseAsync(peer, share, file, token);
    }

    private static async Task TestSameHandleCopyAsync(CancellationToken token)
    {
        const int start = 3, end = 11, written = 7, bufferSize = 2;
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token, ioLimit: bufferSize);
        Task<SmbFile> open = share.OpenFileAsync("same-handle.bin", FileMode.Open, FileAccess.ReadWrite,
            cancellationToken: token);
        await peer.RespondCreateAsync(token);
        SmbFile file = await open;
        await file.SeekAsync(start, SeekOrigin.Begin, token);

        Stream stream = file;
        try
        {
            await stream.CopyToAsync(stream, bufferSize, token);
            throw new InvalidOperationException("Expected Stream.CopyToAsync to reject the same handle.");
        }
        catch (ArgumentException error) when (error.ParamName == "destination") { }

        byte[] key = new byte[28];
        key.AsSpan(0, 24).Fill(9);
        byte[] info = new byte[24];
        Put64(info.AsSpan(8), end);
        byte[] counts = new byte[12];
        Put32(counts, 1);
        Put32(counts.AsSpan(4), written);
        Put32(counts.AsSpan(8), written);

        Func<Task<SmbCopyResult>>[] copyOperations =
        [
            () => file.WriteToWithResultAsync(file, token),
            () => file.ReadFromWithResultAsync(file, token)
        ];
        foreach (Func<Task<SmbCopyResult>> copyFile in copyOperations)
        {
            foreach (uint status in new[] { StatusSuccess, StatusNotSupported })
            {
                await file.SeekAsync(start, SeekOrigin.Begin, token);
                Task<SmbCopyResult> copy = copyFile();
                Message request = await ReceiveResumeKeyAsync(copy);
                await peer.RespondAsync(request,
                    ClientResponseWire.EncodeIoctl(FSCTLSrvRequestResumeKey, Peer.FileId, 1, null, key), token);

                request = await ReceiveCopyRequestAsync(peer, copy, CmdQueryInfo, token);
                ClientQueryInfoRequest query = ClientRequestWire.DecodeQueryInfo(request.Body);
                if (query.FileId != Peer.FileId || query is not { InfoType: InfoFile, FileInfoClass: FileStandardInfoClass })
                    throw new InvalidOperationException("Expected FileStandardInformation on the open handle.");
                await peer.RespondAsync(request, ClientResponseWire.EncodeInfo(info), token);

                request = await ReceiveCopyRequestAsync(peer, copy, CmdIoctl, token);
                ClientIoctlRequest ioctl = ClientRequestWire.DecodeIoctl(request.Body);
                if (ioctl.ControlCode != FSCTLSrvCopychunk || ioctl.FileId != Peer.FileId ||
                    !ioctl.Input.Span.SequenceEqual(ClientCopyWire.EncodeCopy(key.AsSpan(0, 24),
                        [new ClientCopyChunk(start, end, end)])))
                    throw new InvalidOperationException("Expected COPYCHUNK on the open handle with its target at EOF.");

                if (status == StatusSuccess)
                {
                    await peer.RespondAsync(request,
                        ClientResponseWire.EncodeIoctl(FSCTLSrvCopychunk, Peer.FileId, 1, null, counts), token);
                    CheckCopyResult(await copy, written, null);
                }
                else
                {
                    await peer.RespondErrorAsync(request, status, token);
                    SmbCopyResult result = await copy;
                    if (result.BytesCopied != -1 || result.Error is not SmbLinkException
                        { Operation: "copy", InnerException: SmbResponseException { Status: StatusNotSupported } } error ||
                        error.OldPath != file.Name || error.NewPath != file.Name)
                        throw new InvalidOperationException("Expected a link error naming the open file twice.", result.Error);
                }

                CheckCopyCount(await file.SeekAsync(0, SeekOrigin.Current, token), end);
            }

            await file.SeekAsync(start, SeekOrigin.Begin, token);
            Task<SmbCopyResult> fallback = copyFile();
            await peer.RespondErrorAsync(await ReceiveResumeKeyAsync(fallback), StatusNotSupported, token);
            Message read = await peer.ReceiveReadAsync(start, bufferSize, token);
            byte[] data = "ab"u8.ToArray();
            await peer.RespondReadAsync(read, data, token);
            Message write = await peer.ReceiveAsync(CmdWrite, token);
            ClientWriteRequest fields = ClientRequestWire.DecodeWrite(write.Body);
            if (fields.FileId != Peer.FileId || fields.Offset != start + bufferSize)
                throw new InvalidOperationException("Expected WRITE on the open handle after advancing the read position.");
            CheckCopyBytes(fields.Data.Span, data);
            await peer.RespondAsync(write, ClientResponseWire.EncodeWrite(bufferSize, 0), token);
            Message eof = await peer.ReceiveReadAsync(start + 2 * bufferSize, bufferSize, token);
            await peer.RespondErrorAsync(eof, StatusEndOfFile, token);
            CheckCopyResult(await fallback, bufferSize, null);
            CheckCopyCount(await file.SeekAsync(0, SeekOrigin.Current, token), start + 2 * bufferSize);
        }

        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task<SmbCopyResult> canceled = file.WriteToWithResultAsync(file, cancellation.Token);
        await ReceiveResumeKeyAsync(canceled);
        Task<long> seek = file.SeekAsync(0, SeekOrigin.Current, token);
        if (seek.IsCompleted)
            throw new InvalidOperationException("A seek bypassed the pending same-handle copy.");
        cancellation.Cancel();
        try
        {
            await canceled;
            throw new InvalidOperationException("Expected cancellation during a same-handle copy to throw.");
        }
        catch (SmbLinkException error) when (error.InnerException is SmbContextException) { }
        CheckCopyCount(await seek, start + 2 * bufferSize);

        Task close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;

        async Task<Message> ReceiveResumeKeyAsync(Task<SmbCopyResult> copy)
        {
            Message request = await ReceiveCopyRequestAsync(peer, copy, CmdIoctl, token);
            ClientIoctlRequest ioctl = ClientRequestWire.DecodeIoctl(request.Body);
            if (ioctl.ControlCode != FSCTLSrvRequestResumeKey || ioctl.FileId != Peer.FileId)
                throw new InvalidOperationException("Expected a resume key request on the open handle.");
            return request;
        }
    }

    private static async Task TestCopiesAfterCloseAsync(Peer peer, SmbShare share, SmbFile file, CancellationToken token)
    {
        await file.SeekAsync(3, SeekOrigin.Begin, token);
        using var output = new MemoryStream();
        Task<SmbCopyResult> copying = file.WriteToWithResultAsync(output, token);
        Message request = await ReceiveCopyRequestAsync(peer, copying, CmdRead, token);
        ClientReadRequest read = ClientRequestWire.DecodeRead(request.Body.Span);
        if (read.FileId != default || read.Offset != 3)
            throw new InvalidOperationException("Expected READ at the current position with a cleared file ID.");
        await peer.RespondErrorAsync(request, StatusInvalidHandle, token);
        CheckClosedCopy(await copying, 0, "read", file.Name);
        CheckCopyCount(await file.SeekAsync(0, SeekOrigin.Current, token), 3);

        using var input = new MemoryStream(CopyData);
        copying = file.ReadFromWithResultAsync(input, token);
        request = await ReceiveCopyRequestAsync(peer, copying, CmdWrite, token);
        ClientWriteRequest write = ClientRequestWire.DecodeWrite(request.Body);
        if (write.FileId != default || write.Offset != 3 || !write.Data.Span.SequenceEqual(CopyData))
            throw new InvalidOperationException("Expected WRITE at the current position with a cleared file ID.");
        await peer.RespondErrorAsync(request, StatusInvalidHandle, token);
        CheckClosedCopy(await copying, 0, "write", file.Name);
        CheckCopyCount(await file.SeekAsync(0, SeekOrigin.Current, token), 2);

        Task<SmbFile> opened = share.CreateAsync("copy-target.bin", token);
        await peer.RespondCreateAsync(token);
        SmbFile destination = await opened;
        copying = file.WriteToWithResultAsync(destination, token);
        request = await ReceiveCopyRequestAsync(peer, copying, CmdIoctl, token);
        ClientIoctlRequest ioctl = ClientRequestWire.DecodeIoctl(request.Body);
        if (ioctl.FileId != default || ioctl.ControlCode != FSCTLSrvRequestResumeKey)
            throw new InvalidOperationException("Expected a resume key request with a cleared file ID.");
        await peer.RespondErrorAsync(request, StatusInvalidHandle, token);
        SmbCopyResult serverCopy = await copying;
        if (serverCopy.BytesCopied != -1 || serverCopy.Error is not SmbLinkException
            { Operation: "copy", InnerException: SmbResponseException { Status: StatusInvalidHandle } })
            throw new InvalidOperationException("Expected a server-copy link error with count -1.", serverCopy.Error);

        Task close = destination.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
        await ExpectDisposedAsync(file.CopyToAsync(output, CopyReadSize, token));
        await file.DisposeAsync();
        await ExpectDisposedAsync(file.WriteToWithResultAsync(output, token));

        static void CheckClosedCopy(SmbCopyResult result, long count, string operation, string name)
        {
            if (result.BytesCopied != count || result.Error is not SmbPathException
                { InnerException: SmbResponseException { Status: StatusInvalidHandle } } error ||
                error.Operation != operation || error.Path != name)
                throw new InvalidOperationException($"Expected a {operation} path error with count {count}.", result.Error);
        }

        static async Task ExpectDisposedAsync(Task copy)
        {
            try { await copy; }
            catch (ObjectDisposedException) { return; }
            throw new InvalidOperationException("Expected the copy to require an open handle.");
        }
    }

    private static async Task<Message> ReceiveCopyRequestAsync(Peer peer, Task<SmbCopyResult> copying,
        ushort command, CancellationToken token)
    {
        Task<Message> receiving = peer.ReceiveAsync(command, token);
        if (await Task.WhenAny(receiving, copying) == copying)
            throw new InvalidOperationException("The copy ended before sending its request.", (await copying).Error);
        return await receiving;
    }

    private static async Task TestCopyWithEmptyRepliesAsync(SmbFile file, Peer peer, CancellationToken token)
    {
        file.Position = 0;
        using var output = new MemoryStream();
        Task<SmbCopyResult> copy = file.WriteToWithResultAsync(output, token);
        Message request = await peer.ReceiveReadAsync(0, CreditAccount.PayloadPerCredit, token);
        await peer.RespondReadAsync(request, [], token);
        request = await ReceiveCopyRequestAsync(peer, copy, CmdRead, token);
        CheckCopyCount((long)ClientRequestWire.DecodeRead(request.Body.Span).Offset, 0);
        await peer.RespondReadAsync(request, CopyData[..CopyReadSize], token);
        request = await peer.ReceiveReadAsync(CopyReadSize, CreditAccount.PayloadPerCredit, token);
        await peer.RespondErrorAsync(request, StatusAccessDenied, token);
        SmbCopyResult result = await copy;
        CheckCopyCount(result.BytesCopied, CopyReadSize);
        CheckCopyBytes(output.ToArray(), CopyData.AsSpan(0, CopyReadSize));
        CheckCopyPosition(file, CopyReadSize);
        if (result.Error is not SmbPathException { Operation: "read", InnerException: UnauthorizedAccessException })
            throw new InvalidOperationException("Expected a copy read permission error.", result.Error);

        using var input = new ShortCopyReader(CopyData[..(CopyReadSize * 2)]);
        copy = file.ReadFromWithResultAsync(input, token);
        request = await peer.ReceiveAsync(CmdWrite, token);
        await peer.RespondAsync(request, ClientResponseWire.EncodeWrite(0, 0), token);
        request = await ReceiveCopyRequestAsync(peer, copy, CmdWrite, token);
        ClientWriteRequest write = ClientRequestWire.DecodeWrite(request.Body);
        CheckCopyCount((long)write.Offset, CopyReadSize);
        CheckCopyBytes(write.Data.Span, CopyData.AsSpan(0, CopyReadSize));
        await peer.RespondAsync(request, ClientResponseWire.EncodeWrite(CopyReadSize, 0), token);
        request = await peer.ReceiveAsync(CmdWrite, token);
        await peer.RespondErrorAsync(request, DiskFull, token);
        result = await copy;
        CheckCopyCount(result.BytesCopied, CopyReadSize);
        CheckCopyPosition(file, 2 * CopyReadSize - 1);
        if (result.Error is not SmbPathException { Operation: "write", InnerException: SmbResponseException { Status: DiskFull } })
            throw new InvalidOperationException("Expected a copy write disk-full error.", result.Error);
    }

    private static async Task TestStreamCopyThroughEofAsync(SmbFile file, Peer peer, CancellationToken token)
    {
        file.Position = 0;
        using var output = new MemoryStream();
        Task copy = file.CopyToAsync(output, 2, token);
        await peer.RespondReadAsync(await peer.ReceiveReadAsync(0, 2, token), [(byte)'a'], token);
        await peer.RespondReadAsync(await peer.ReceiveReadAsync(1, 2, token), [], token);
        Task<Message> retry = peer.ReceiveReadAsync(1, 2, token);
        if (await Task.WhenAny(copy, retry) == copy)
        {
            await copy;
            throw new InvalidOperationException($"Stream.CopyToAsync stopped after {output.Length} byte(s) before SMB EOF.");
        }
        await peer.RespondReadAsync(await retry, "bc"u8.ToArray(), token);
        await peer.RespondErrorAsync(await peer.ReceiveReadAsync(3, 2, token), StatusEndOfFile, token);
        await copy;
        CheckCopyBytes(output.ToArray(), "abc"u8);
        CheckCopyPosition(file, 3);

        using var stop = new CancellationTokenSource();
        copy = file.CopyToAsync(output, 2, stop.Token);
        await peer.RespondReadAsync(await peer.ReceiveReadAsync(3, 2, token), [], token);
        Message pending = await peer.ReceiveReadAsync(3, 2, token);
        stop.Cancel();
        await ExpectPathErrorAsync(copy.WaitAsync(token), "read", file.Name,
            error => error is SmbContextException canceled && canceled.CancellationToken == stop.Token);
        await peer.RespondReadAsync(pending, [(byte)'d'], token);
        CheckCopyBytes(output.ToArray(), "abc"u8);
        CheckCopyPosition(file, 3);
    }

    private static async Task TestIndependentStreamCancellationAsync(SmbFile file, Peer peer, CancellationToken token)
    {
        var streamError = new OperationCanceledException(new CancellationToken(canceled: true));
        file.Position = 0;
        using var source = new ShortCopyReader(CopyData[..CopyReadSize], streamError);
        Task<SmbCopyResult> upload = file.ReadFromWithResultAsync(source, token);
        await RespondToCopyWritesAsync(peer, CopyData[..CopyReadSize], token);
        CheckCopyResult(await upload, CopyReadSize, streamError);
        CheckCopyPosition(file, CopyReadSize);

        foreach (int partial in new[] { 0, 1 })
        {
            file.Position = 0;
            using var destination = new FailingCopyWriter(streamError, partial);
            Task<SmbCopyResult> download = file.WriteToWithResultAsync(destination, token);
            await RespondToCopyReadsAsync(peer, 2 * CopyReadSize, token);
            CheckCopyResult(await download, CopyReadSize, streamError);
            CheckCopyBytes(destination.ToArray(), CopyData.AsSpan(0, CopyReadSize + partial));
            CheckCopyPosition(file, 2 * CopyReadSize);
        }
    }

    private static async Task TestCountedCopiesAsync(SmbFile file, Peer peer, CancellationToken token)
    {
        var writeError = new IOException("short write");
        var readError = new IOException("reader failed after producing data");
        var callbackCanceled = new OperationCanceledException(new CancellationToken(canceled: true));
        foreach (Exception? failure in new Exception?[] { null, null, writeError, callbackCanceled })
        {
            file.Position = 0;
            using var output = new MemoryStream();
            Task<SmbCopyResult> download = file.WriteToCountedAsync((buffer, callbackToken) =>
            {
                if (callbackToken != token)
                    throw new InvalidOperationException("The writer received a different token.");
                int count = output.Length == 0 ? buffer.Length : 1;
                output.Write(buffer.Span[..count]);
                return ValueTask.FromResult(new SmbWriteResult(count, count == buffer.Length ? null : failure));
            }, token);
            await RespondToCopyReadsAsync(peer, 2 * CopyReadSize, token);
            SmbCopyResult result = await download;
            CheckCopyResult(result, CopyReadSize + 1, failure ?? SmbErrors.ShortWrite);
            CheckCopyBytes(output.ToArray(), CopyData.AsSpan(0, CopyReadSize + 1));
            CheckCopyCount(output.Position, CopyReadSize + 1);
            CheckCopyPosition(file, 2 * CopyReadSize);
        }

        if (SmbErrors.ShortWrite.Message != "short write")
            throw new InvalidOperationException("Expected the Go short-write message.");

        try
        {
            new SmbCopyResult(1, SmbErrors.ShortWrite).GetBytesCopiedOrThrow();
            throw new InvalidOperationException("Expected the short-write result to throw.");
        }
        catch (IOException error) when (error.Message == "short write" && !ReferenceEquals(error, SmbErrors.ShortWrite)) { }
        if (SmbErrors.ShortWrite.StackTrace is not null)
            throw new InvalidOperationException("The shared short-write error acquired a stack trace.");

        var readerErrors = new Exception[]
        {
            readError, SmbErrors.EndOfFile, new EndOfStreamException("EOF"),
            new IOException("reader stopped", SmbErrors.EndOfFile), callbackCanceled
        };
        foreach (Exception failure in readerErrors)
        {
            file.Position = 0;
            Exception? expected = ReferenceEquals(failure, SmbErrors.EndOfFile) ? null : failure;
            CheckCopyResult(await file.ReadFromCountedAsync((_, _) =>
                ValueTask.FromResult(new SmbReadResult(0, failure)), token), 0, expected);
            CheckCopyPosition(file, 0);
            int calls = 0;
            Task<SmbCopyResult> upload = file.ReadFromCountedAsync((buffer, callbackToken) =>
            {
                if (callbackToken != token)
                    throw new InvalidOperationException("The reader received a different token.");
                switch (++calls)
                {
                    case 1: return ValueTask.FromResult(default(SmbReadResult));
                    case 2:
                        CopyData.AsSpan(0, CopyReadSize).CopyTo(buffer.Span);
                        return ValueTask.FromResult(new SmbReadResult(CopyReadSize, failure));
                    default: throw new InvalidOperationException("The copy read again after the final result.");
                }
            }, token);
            await RespondToCopyWritesAsync(peer, CopyData[..CopyReadSize], token);
            CheckCopyResult(await upload, CopyReadSize, expected);
            CheckCopyPosition(file, CopyReadSize);
        }

        Task<SmbCopyResult> denied = file.ReadFromCountedAsync((buffer, _) =>
        {
            buffer.Span[0] = 42;
            return ValueTask.FromResult(new SmbReadResult(1, readError));
        }, token);
        Message request = await peer.ReceiveAsync(CmdWrite, token);
        await peer.RespondErrorAsync(request, DiskFull, token);
        SmbCopyResult deniedResult = await denied;
        if (deniedResult is not { BytesCopied: 0, Error: SmbPathException
            { Operation: "write", InnerException: SmbResponseException { Status: DiskFull } } })
            throw new InvalidOperationException("The SMB write error must take precedence.", deniedResult.Error);
        CheckCopyPosition(file, CopyReadSize - 1);

        CheckCopyResult(await file.ReadFromCountedAsync((_, _) => ValueTask.FromResult(new SmbReadResult(-1, readError)),
            token), 0, readError);
        CheckCopyPosition(file, CopyReadSize - 1);

        file.Position = 0;
        using var stopWriting = new CancellationTokenSource();
        Task<SmbCopyResult> canceledWrite = file.WriteToCountedAsync((_, _) =>
        {
            stopWriting.Cancel();
            return ValueTask.FromResult(new SmbWriteResult(1, callbackCanceled));
        }, stopWriting.Token);
        await RespondToCopyReadsAsync(peer, CopyReadSize, token);
        try
        {
            await canceledWrite;
            throw new InvalidOperationException("The writer canceled the per-call token.");
        }
        catch (OperationCanceledException error) when (error.CancellationToken == stopWriting.Token) { }
        CheckCopyPosition(file, CopyReadSize);

        using var stop = new CancellationTokenSource();
        try
        {
            await file.ReadFromCountedAsync((_, _) =>
            {
                stop.Cancel();
                return ValueTask.FromResult(default(SmbReadResult));
            }, stop.Token);
            throw new InvalidOperationException("The reader canceled the per-call token.");
        }
        catch (OperationCanceledException error) when (error.CancellationToken == stop.Token) { }
        await ExpectCanceledAsync(file.WriteToCountedAsync((_, _) =>
            throw new InvalidOperationException("A pre-canceled copy invoked its writer."), stop.Token));

        try
        {
            await file.ReadFromCountedAsync((buffer, _) => ValueTask.FromResult(new SmbReadResult(buffer.Length + 1, null)),
                token);
            throw new InvalidOperationException("The reader reported more bytes than it was given.");
        }
        catch (ArgumentOutOfRangeException) { }

        file.Position = 0;
        Task<SmbCopyResult> invalidWrite = file.WriteToCountedAsync((_, _) =>
            ValueTask.FromResult(new SmbWriteResult(-1, null)), token);
        await RespondToCopyReadsAsync(peer, CopyReadSize, token);
        try
        {
            await invalidWrite;
            throw new InvalidOperationException("The writer reported a negative count.");
        }
        catch (ArgumentOutOfRangeException) { }
    }

    private static async Task RespondToCopyWritesAsync(Peer peer, byte[] data, CancellationToken token)
    {
        using var written = new MemoryStream();
        for (int offset = 0; offset < data.Length; offset += CopyReadSize)
        {
            Message request = await peer.ReceiveAsync(CmdWrite, token);
            ClientWriteRequest fields = ClientRequestWire.DecodeWrite(request.Body);
            int length = Math.Min(CopyReadSize, data.Length - offset);
            if (fields.Offset != (ulong)offset || fields.Data.Length != length)
                throw new InvalidOperationException($"Expected a copy WRITE of {length} bytes at offset {offset}.");
            written.Write(fields.Data.Span);
            await peer.RespondAsync(request, ClientResponseWire.EncodeWrite((uint)length, 0), token);
        }
        CheckCopyBytes(written.ToArray(), data);
    }

    private static async Task RespondToCopyReadsAsync(Peer peer, int length, CancellationToken token)
    {
        for (int offset = 0; offset < length; offset += CopyReadSize)
        {
            Message request = await peer.ReceiveReadAsync((ulong)offset, CreditAccount.PayloadPerCredit, token);
            await peer.RespondReadAsync(request, CopyData[offset..(offset + CopyReadSize)], token);
        }
    }

    private static async Task TestServerCopyResultAsync(Peer peer, SmbShare share, SmbFile source,
        CancellationToken token)
    {
        Task<SmbFile> open = share.CreateAsync("copy-destination.bin", token);
        Message request = await peer.ReceiveAsync(CmdCreate, token);
        var create = new CreateResponse { FileId = CopyDestinationId };
        await peer.RespondAsync(request, Peer.EncodeBody(create.Append), token);
        SmbFile destination = await open;

        try
        {
            await source.WriteToWithResultAsync(destination, new CancellationToken(true));
            throw new InvalidOperationException("Expected server-copy cancellation to throw.");
        }
        catch (SmbLinkException canceled) when (canceled.InnerException is SmbContextException) { }

        source.Position = 0;
        destination.Position = 3;

        Task<SmbCopyResult> copy = destination.ReadFromWithResultAsync(source, token);
        await RespondToServerCopyAsync(peer, StatusAccessDenied, (uint)CopyData.Length, token);
        SmbCopyResult result = await copy;
        if (result.BytesCopied != -1 || result.Error is not SmbLinkException
            {
                Operation: "copy",
                InnerException: UnauthorizedAccessException
                    { InnerException: SmbResponseException { Status: StatusAccessDenied } }
            } error ||
            error.OldPath != source.Name || error.NewPath != destination.Name)
            throw new InvalidOperationException("Expected a server-copy link error with count -1.", result.Error);
        CheckCopyPosition(source, CopyData.Length);
        CheckCopyPosition(destination, 3);

        source.Position = 0;
        copy = source.WriteToWithResultAsync(destination, token);
        await RespondToServerCopyAsync(peer, StatusSuccess, (uint)CopyData.Length, token);
        CheckCopyResult(await copy, CopyData.Length, null);
        CheckCopyPosition(source, CopyData.Length);
        CheckCopyPosition(destination, 3);

        Task close = destination.CloseAsync(token);
        request = await peer.ReceiveAsync(CmdClose, token);
        var response = new CloseResponse();
        await peer.RespondAsync(request, Peer.EncodeBody(response.Append), token);
        await close;
    }

    private static async Task TestDirectoryAdapterCopyDispatchAsync(CancellationToken token)
    {
        foreach (string mode in new[] { "adapter-read-from", "adapter-write-to", "adapter-copy-to", "share-read-from", "adapter-target" })
        {
            await using Peer peer = await Peer.CreateAsync(token);
            SmbShare share = await peer.MountAsync(token, ioLimit: 2);
            SmbDirectoryFileSystem directory = share.DirFS("root");
            bool adapterTarget = mode == "adapter-target";
            Task<SmbFile> openSource = mode == "share-read-from" || adapterTarget
                ? share.OpenAsync(@"root\source", token)
                : directory.OpenAsync("source", token);
            await peer.RespondCreateAsync(token, size: 2, expectedPath: @"root\source");
            SmbFile source = await openSource;

            Task<SmbFile> openDestination = adapterTarget
                ? directory.OpenAsync("destination", token)
                : share.OpenFileAsync("destination", SmbOpenFlags.ReadWrite, cancellationToken: token);
            Message request = await peer.ReceiveAsync(CmdCreate, token);
            await peer.RespondAsync(request, Peer.EncodeBody(new CreateResponse { FileId = CopyDestinationId }.Append), token);
            SmbFile destination = await openDestination;
            destination.Position = 3;

            Task copy = mode switch
            {
                "adapter-copy-to" => source.CopyToAsync(destination, 2, token),
                "adapter-write-to" or "adapter-target" => source.WriteToWithResultAsync(destination, token),
                _ => destination.ReadFromWithResultAsync(source, token)
            };

            bool buffered = mode == "adapter-read-from" || adapterTarget;
            if (buffered)
            {
                request = await peer.ReceiveReadAsync(0, 2, token);
                await peer.RespondReadAsync(request, "ab"u8.ToArray(), token);
                request = await peer.ReceiveWriteAsync(3, "ab"u8.ToArray(), token, CopyDestinationId);
                if (adapterTarget)
                {
                    await peer.RespondErrorAsync(request, StatusAccessDenied, token);
                }
                else
                {
                    await peer.RespondAsync(request, ClientResponseWire.EncodeWrite(2, 0), token);
                    request = await peer.ReceiveReadAsync(2, 2, token);
                    await peer.RespondErrorAsync(request, StatusEndOfFile, token);
                }
            }
            else
            {
                await RespondToServerCopyAsync(peer, StatusSuccess, 2, token);
            }

            await copy;
            if (copy is Task<SmbCopyResult> counted)
            {
                SmbCopyResult result = await counted;
                if (adapterTarget)
                {
                    if (result.BytesCopied != 0 || result.Error is not SmbPathException
                        {
                            Operation: "write",
                            Path: @"root\destination",
                            InnerException: UnauthorizedAccessException
                        })
                        throw new InvalidOperationException("The adapter target should receive a buffered write.", result.Error);
                }
                else
                {
                    CheckCopyResult(result, 2, null);
                }
            }

            CheckCopyPosition(source, 2);
            CheckCopyPosition(destination, adapterTarget ? 2 : buffered ? 5 : 3);
            Task closeDestination = destination.CloseAsync(token);
            request = await peer.ReceiveAsync(CmdClose, token);
            await peer.RespondAsync(request, Peer.EncodeBody(new CloseResponse().Append), token);
            await closeDestination;
            Task closeSource = source.CloseAsync(token);
            await peer.RespondCloseAsync(token);
            await closeSource;
        }
    }

    private static async Task RespondToServerCopyAsync(Peer peer, uint status, uint size, CancellationToken token)
    {
        Message request = await peer.ReceiveAsync(CmdIoctl, token);
        ClientIoctlRequest ioctl = ClientRequestWire.DecodeIoctl(request.Body);
        if (ioctl.ControlCode != FSCTLSrvRequestResumeKey || ioctl.FileId.Equals(CopyDestinationId))
            throw new InvalidOperationException("Expected a resume key request on the source handle.");
        byte[] key = new byte[28];
        key.AsSpan(0, 24).Fill(9);
        await peer.RespondAsync(request, ClientResponseWire.EncodeIoctl(ioctl.ControlCode, ioctl.FileId, 1, null, key), token);

        request = await peer.ReceiveAsync(CmdQueryInfo, token);
        byte[] info = new byte[24];
        Put64(info.AsSpan(8), size);
        await peer.RespondAsync(request, ClientResponseWire.EncodeInfo(info), token);

        request = await peer.ReceiveAsync(CmdIoctl, token);
        ioctl = ClientRequestWire.DecodeIoctl(request.Body);
        if (ioctl.ControlCode != FSCTLSrvCopychunk || !ioctl.FileId.Equals(CopyDestinationId) ||
            !ioctl.Input.Span.SequenceEqual(ClientCopyWire.EncodeCopy(key.AsSpan(0, 24),
                [new ClientCopyChunk(0, 3, size)])))
            throw new InvalidOperationException("Expected the copy chunk on the destination handle at the requested offsets.");
        if (status != StatusSuccess)
        {
            await peer.RespondErrorAsync(request, status, token);
            return;
        }

        byte[] counts = new byte[12];
        Put32(counts, 1);
        Put32(counts.AsSpan(4), size);
        Put32(counts.AsSpan(8), size);
        await peer.RespondAsync(request, ClientResponseWire.EncodeIoctl(ioctl.ControlCode, ioctl.FileId, 1, null, counts), token);
    }

    private static void CheckCopyResult(SmbCopyResult result, long count, Exception? error)
    {
        if (result.BytesCopied != count)
            throw new InvalidOperationException($"Expected a copy count of {count}, got {result.BytesCopied}.", result.Error);
        if (!ReferenceEquals(result.Error, error))
            throw new InvalidOperationException($"Copy error identity differed. Expected {error?.Message ?? "success"}, got {result.Error?.Message ?? "success"}.", result.Error);
    }

    private static void CheckCopyCount(long actual, long expected)
    {
        if (actual != expected)
            throw new InvalidOperationException($"Expected {expected} bytes, got {actual}.");
    }

    private static void CheckCopyPosition(SmbFile file, long position)
    {
        if (file.Position != position)
            throw new InvalidOperationException($"Expected {file.Name} at offset {position}, got {file.Position}.");
    }

    private static void CheckCopyBytes(ReadOnlySpan<byte> actual, ReadOnlySpan<byte> expected)
    {
        if (!actual.SequenceEqual(expected))
            throw new InvalidOperationException("Copy contents differ from the fixture data.");
    }

    private static async Task ExpectCopyErrorAsync(Task copy, IOException expected)
    {
        try { await copy; }
        catch (IOException error) when (ReferenceEquals(error, expected)) { return; }
        throw new InvalidOperationException("Expected the original stream error.");
    }

    private sealed class ShortCopyReader(byte[] data, Exception? error = null) : MemoryStream(data, writable: false)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            error is not null && Position == Length
                ? ValueTask.FromException<int>(error)
                : base.ReadAsync(buffer[..Math.Min(CopyReadSize, buffer.Length)], cancellationToken);
    }

    private sealed class FailingCopyWriter(Exception error, int acceptedBeforeFailure = 0) : MemoryStream
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Length < CopyReadSize)
                return base.WriteAsync(buffer, cancellationToken);
            Write(buffer.Span[..acceptedBeforeFailure]);
            return ValueTask.FromException(error);
        }
    }
}
