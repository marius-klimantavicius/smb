using Smb.Client;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

public sealed partial class ResponseBufferTests
{
    private static async Task TestCopyContextAsync(CancellationToken token)
    {
        await TestSameViewCopyContextAsync(false, token);
        await TestSameViewCopyContextAsync(true, token);
        await TestDifferentViewCopyContextAsync(false, token);
        await TestDifferentViewCopyContextAsync(true, token);
        await TestStreamWriteCopyContextAsync(false, token);
        await TestStreamWriteCopyContextAsync(true, token);
        await TestStreamReadCopyContextAsync(token);
    }

    private static async Task TestSameViewCopyContextAsync(bool fallback, CancellationToken token)
    {
        const int batch = 16 * 1024 * 1024;

        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token, ioLimit: 2);
        using var cancellation = new CancellationTokenSource();
        var view = share.WithContext(cancellation.Token);
        var source = await OpenCopyFileAsync(peer, view, "source.bin", Peer.FileId, token);
        var destination = await OpenCopyFileAsync(peer, view, "destination.bin", CopyDestinationId, token);
        await destination.SeekAsync(3, SeekOrigin.Begin, token);

        var copy = destination.ReadFromWithResultAsync(source, token);
        var resume = await ReceiveCopyRequestAsync(peer, copy, CmdIoctl, token);
        var request = ClientRequestWire.DecodeIoctl(resume.Body);
        if (request.ControlCode != FSCTLSrvRequestResumeKey || request.FileId != Peer.FileId)
            throw new InvalidOperationException("Expected the source handle's resume key request.");

        if (fallback)
        {
            await peer.RespondErrorAsync(resume, StatusNotSupported, token);
            await peer.RespondReadAsync(await peer.ReceiveReadAsync(0, 2, token), [1, 2], token);

            var write = await peer.ReceiveWriteAsync(3, [1, 2], token, CopyDestinationId);
            await peer.RespondAsync(write, ClientResponseWire.EncodeWrite(2, 0), token);

            var pending = await peer.ReceiveReadAsync(2, 2, token);
            cancellation.Cancel();
            CheckCopyContext(await copy, 2, "read", source);
            await peer.RespondReadAsync(pending, [3, 4], token);
        }
        else
        {
            await peer.RespondAsync(resume, ClientResponseWire.EncodeIoctl(request.ControlCode, request.FileId, 1, null, new byte[28]), token);

            var query = await peer.ReceiveAsync(CmdQueryInfo, token);
            var info = new byte[24];
            Put64(info.AsSpan(8), batch + 1);
            await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(info), token);

            var first = await ReceiveCopyRequestAsync(peer, copy, CmdIoctl, token);
            var counts = new byte[12];
            Put32(counts, 16);
            Put32(counts.AsSpan(4), 1024 * 1024);
            Put32(counts.AsSpan(8), batch);
            await peer.RespondAsync(first, ClientResponseWire.EncodeIoctl(FSCTLSrvCopychunk, CopyDestinationId, 1, null, counts), token);

            var pending = await ReceiveCopyRequestAsync(peer, copy, CmdIoctl, token);
            request = ClientRequestWire.DecodeIoctl(pending.Body);
            if (request.ControlCode != FSCTLSrvCopychunk || request.FileId != CopyDestinationId)
                throw new InvalidOperationException("Expected a second copy chunk request on the destination handle.");

            cancellation.Cancel();

            var result = await copy;
            if (result.BytesCopied != -1 || result.Error is not SmbLinkException { Operation: "copy", InnerException: SmbContextException { IsTimeout: false, Message: "context canceled" } } link ||
                link.OldPath != source.Name || link.NewPath != destination.Name)
            {
                throw new InvalidOperationException("Expected the canceled server copy as a link error with count -1.", result.Error);
            }

            await peer.RespondErrorAsync(pending, StatusAccessDenied, token);
        }

        await CheckCopyPositionsAsync(source, fallback ? 2 : batch + 1, destination, fallback ? 5 : 3, token);
        await DisposeCopyFileAsync(peer, source, Peer.FileId, token);
        await DisposeCopyFileAsync(peer, destination, CopyDestinationId, token);
    }

    private static async Task TestDifferentViewCopyContextAsync(bool expireDestination, CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token, ioLimit: 2);
        var clock = new DeadlineClock();
        using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), timeProvider: clock);
        var expiring = share.WithDeadline(deadline);
        var source = await OpenCopyFileAsync(peer, expireDestination ? share : expiring, "source.bin", Peer.FileId, token);
        var destination = await OpenCopyFileAsync(peer, expireDestination ? expiring : share, "destination.bin", CopyDestinationId, token);

        var copy = source.WriteToWithResultAsync(destination, token);
        var read = await ReceiveCopyRequestAsync(peer, copy, CmdRead, token);
        if (expireDestination)
            clock.Advance(TimeSpan.FromSeconds(1));

        await peer.RespondReadAsync(read, [1, 2], token);
        if (expireDestination)
        {
            CheckCopyContext(await copy, 0, "write", destination, timeout: true);
        }
        else
        {
            var write = await ReceiveCopyRequestAsync(peer, copy, CmdWrite, token);
            var request = ClientRequestWire.DecodeWrite(write.Body);
            if (request.FileId != CopyDestinationId || request.Offset != 0)
                throw new InvalidOperationException("Expected the ordinary write on the destination handle.");

            CheckCopyBytes(request.Data.Span, [1, 2]);
            clock.Advance(TimeSpan.FromSeconds(1));
            await peer.RespondAsync(write, ClientResponseWire.EncodeWrite(2, 0), token);
            CheckCopyContext(await copy, 2, "read", source, timeout: true);
        }

        await CheckCopyPositionsAsync(source, 2, destination, expireDestination ? -1 : 2, token);
        await DisposeCopyFileAsync(peer, source, Peer.FileId, token);
        await DisposeCopyFileAsync(peer, destination, CopyDestinationId, token);
    }

    private static async Task TestStreamWriteCopyContextAsync(bool cancelPerCall, CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token, ioLimit: 2);
        using var cancellation = new CancellationTokenSource();
        var view = cancelPerCall ? share : share.WithContext(cancellation.Token);
        var destination = await OpenCopyFileAsync(peer, view, "destination.bin", Peer.FileId, token);
        using var input = new MemoryStream(new byte[] { 1, 2, 3, 4 });
        var copy = destination.ReadFromWithResultAsync(input, cancelPerCall ? cancellation.Token : token);
        await peer.RespondWriteAsync(0, [1, 2], 2, token);
        await peer.RespondWriteAsync(2, [3, 4], 1, token);

        var pending = await peer.ReceiveWriteAsync(3, [4], token);
        cancellation.Cancel();
        if (cancelPerCall)
            await ExpectContextAsync(copy, false, "write", destination.Name);
        else
            CheckCopyContext(await copy, 2, "write", destination);

        CheckCopyCount(await destination.SeekAsync(0, SeekOrigin.Current, token), 1);
        await peer.RespondAsync(pending, ClientResponseWire.EncodeWrite(1, 0), token);

        input.Position = cancelPerCall ? 2 : input.Length;
        await destination.SeekAsync(2, SeekOrigin.Begin, token);

        var retry = destination.ReadFromWithResultAsync(input, token);
        if (cancelPerCall)
            await peer.RespondWriteAsync(2, [3, 4], 2, token);

        CheckCopyResult(await retry, cancelPerCall ? 2 : 0, null);
        await DisposeCopyFileAsync(peer, destination, Peer.FileId, token);
    }

    private static async Task TestStreamReadCopyContextAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token, ioLimit: 2);
        using var cancellation = new CancellationTokenSource();
        var source = await OpenCopyFileAsync(peer, share.WithContext(cancellation.Token), "source.bin", Peer.FileId, token);
        await using var output = new CancelingCopyWriter(cancellation);
        var copy = source.WriteToWithResultAsync(output, token);
        await peer.RespondReadAsync(await peer.ReceiveReadAsync(0, 2, token), [1, 2], token);
        CheckCopyContext(await copy, 2, "read", source);
        CheckCopyBytes(output.ToArray(), [1, 2]);
        CheckCopyCount(await source.SeekAsync(0, SeekOrigin.Current, token), 2);
        await DisposeCopyFileAsync(peer, source, Peer.FileId, token);
    }

    private static void CheckCopyContext(SmbCopyResult result, long count, string operation, SmbFile file, bool timeout = false)
    {
        if (result.BytesCopied != count || result.Error is not SmbPathException { InnerException: SmbContextException cause } error || error.Operation != operation || error.Path != file.Name ||
            cause.IsTimeout != timeout || cause.Message != (timeout ? "context deadline exceeded" : "context canceled"))
        {
            throw new InvalidOperationException($"Expected {count} copied bytes and a {operation} context error for {file.Name}.", result.Error);
        }
    }

    private static async Task CheckCopyPositionsAsync(SmbFile source, long sourcePosition, SmbFile destination, long destinationPosition, CancellationToken token)
    {
        CheckCopyCount(await source.SeekAsync(0, SeekOrigin.Current, token), sourcePosition);
        CheckCopyCount(await destination.SeekAsync(0, SeekOrigin.Current, token), destinationPosition);
    }

    private static async Task<SmbFile> OpenCopyFileAsync(Peer peer, SmbShare share, string path, WireId id, CancellationToken token)
    {
        var open = share.OpenFileAsync(path, FileMode.Open, FileAccess.ReadWrite, cancellationToken: token);
        var request = await peer.ReceiveAsync(CmdCreate, token);
        var response = new CreateResponse { FileId = id };
        await peer.RespondAsync(request, Peer.EncodeBody(response.Append), token);
        return await open;
    }

    private static async Task DisposeCopyFileAsync(Peer peer, SmbFile file, WireId id, CancellationToken token)
    {
        var dispose = file.DisposeAsync().AsTask();
        var request = await peer.ReceiveAsync(CmdClose, token);
        var close = new CloseRequest();
        close.Parse(request.Packet);
        if (close.FileId != id)
            throw new InvalidOperationException("The copy cleanup closed a different handle.");

        var response = new CloseResponse();
        await peer.RespondAsync(request, Peer.EncodeBody(response.Append), token);
        await dispose;
    }

    private sealed class CancelingCopyWriter : MemoryStream
    {
        private readonly CancellationTokenSource _cancellation;

        public CancelingCopyWriter(CancellationTokenSource cancellation)
        {
            _cancellation = cancellation;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _cancellation.Cancel();
            return base.WriteAsync(buffer, cancellationToken);
        }
    }
}
