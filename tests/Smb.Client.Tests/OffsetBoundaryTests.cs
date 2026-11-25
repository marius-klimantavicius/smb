using Smb.Client;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private const long BoundaryStart = long.MaxValue - 1;
    private const ulong FirstUnsignedOffset = 1UL << 63;

    private static async Task TestOffsetBoundaryIoAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token, ioLimit: 2);
        Task<SmbFile> open = share.OpenFileAsync("boundary.bin", FileMode.Open, FileAccess.ReadWrite,
            cancellationToken: token);
        await peer.RespondCreateAsync(token);
        SmbFile file = await open;
        byte[] data = "abc"u8.ToArray();
        file.Position = 7;

        byte[] buffer = new byte[data.Length];
        Task<int> read = file.ReadAtAsync(buffer, BoundaryStart, token).AsTask();
        await RespondToBoundaryReadAsync(peer, data, token);
        CheckCopyCount(await read, data.Length);
        CheckCopyBytes(buffer, data);
        CheckCopyPosition(file, 7);

        Task<int> write = file.WriteAtAsync(data, BoundaryStart, token).AsTask();
        await RespondToBoundaryWriteAsync(peer, (ulong)BoundaryStart, data.AsMemory(0, 2), token);
        await RespondToBoundaryWriteAsync(peer, FirstUnsignedOffset, data.AsMemory(2), token);
        CheckCopyCount(await write, data.Length);
        CheckCopyPosition(file, 7);

        file.Position = BoundaryStart;
        Array.Clear(buffer);
        read = file.ReadAsync(buffer, token).AsTask();
        await RespondToBoundaryReadAsync(peer, data, token);
        CheckCopyCount(await read, data.Length);
        CheckCopyBytes(buffer, data);
        CheckCopyPosition(file, long.MinValue + 1);
        await ExpectOffsetErrorAsync(file.ReadAsync(buffer, token).AsTask(), file, long.MinValue + 1, long.MinValue, "read");

        file.Position = BoundaryStart;
        write = file.WriteStringAsync("abc", token);
        await RespondToBoundaryWriteAsync(peer, (ulong)BoundaryStart, data.AsMemory(0, 2), token);
        await RespondToBoundaryWriteAsync(peer, FirstUnsignedOffset, data.AsMemory(2), token);
        CheckCopyCount(await write, data.Length);
        CheckCopyPosition(file, long.MinValue + 1);
        await ExpectOffsetErrorAsync(file.WriteAsync(data, token).AsTask(), file, long.MinValue + 1, long.MinValue, "write");

        file.Position = BoundaryStart;
        using var output = new MemoryStream();
        Task<SmbCopyResult> copy = file.WriteToWithResultAsync(output, token);
        Message request = await peer.ReceiveReadAsync((ulong)BoundaryStart, 2, token);
        await peer.RespondReadAsync(request, data[..2], token);
        CheckBoundaryCopy(await copy, file, "read");
        CheckCopyBytes(output.ToArray(), data.AsSpan(0, 2));

        file.Position = BoundaryStart;
        using var input = new MemoryStream(data, writable: false);
        copy = file.ReadFromWithResultAsync(input, token);
        await RespondToBoundaryWriteAsync(peer, (ulong)BoundaryStart, data.AsMemory(0, 2), token);
        CheckBoundaryCopy(await copy, file, "write");

        Task close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
    }

    private static async Task RespondToBoundaryReadAsync(Peer peer, byte[] data, CancellationToken token)
    {
        await peer.RespondReadAsync(await peer.ReceiveReadAsync((ulong)BoundaryStart, 2, token), data[..2], token);
        await peer.RespondReadAsync(await peer.ReceiveReadAsync(FirstUnsignedOffset, 1, token), data[2..], token);
    }

    private static async Task RespondToBoundaryWriteAsync(Peer peer, ulong offset, ReadOnlyMemory<byte> data,
        CancellationToken token)
    {
        Message request = await peer.ReceiveAsync(CmdWrite, token);
        ClientWriteRequest fields = ClientRequestWire.DecodeWrite(request.Body);
        if (fields.Offset != offset || !fields.Data.Span.SequenceEqual(data.Span))
            throw new InvalidOperationException($"Expected {data.Length} WRITE bytes at {offset}, got {fields.Data.Length} at {fields.Offset}.");
        await peer.RespondAsync(request, ClientResponseWire.EncodeWrite((uint)data.Length, 0), token);
    }

    private static void CheckBoundaryCopy(SmbCopyResult result, SmbFile file, string operation)
    {
        if (result.BytesCopied != 2 || result.Error is not SmbPathException
            { InnerException: ArgumentOutOfRangeException { ParamName: "offset", ActualValue: long.MinValue } } error ||
            error.Operation != operation || error.Path != file.Name)
            throw new InvalidOperationException("Expected buffered copy to fail on the next transfer after copying two bytes.", result.Error);
        CheckCopyPosition(file, long.MaxValue);
    }

    private static async Task TestOffsetBoundaryServerCopyAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        Task<SmbFile> open = share.OpenAsync("boundary-source.bin", token);
        await peer.RespondCreateAsync(token);
        SmbFile source = await open;
        open = share.CreateAsync("boundary-destination.bin", token);
        Message request = await peer.ReceiveAsync(CmdCreate, token);
        var create = new CreateResponse { FileId = CopyDestinationId };
        await peer.RespondAsync(request, Peer.EncodeBody(create.Append), token);
        SmbFile destination = await open;
        source.Position = long.MaxValue;
        destination.Position = BoundaryStart;

        Task<SmbCopyResult> copy = source.WriteToWithResultAsync(destination, token);
        request = await peer.ReceiveAsync(CmdIoctl, token);
        ClientIoctlRequest ioctl = ClientRequestWire.DecodeIoctl(request.Body);
        if (ioctl.ControlCode != FSCTLSrvRequestResumeKey || ioctl.FileId.Equals(CopyDestinationId))
            throw new InvalidOperationException("Expected a resume key request on the source handle.");
        byte[] key = new byte[28];
        key.AsSpan(0, 24).Fill(9);
        await peer.RespondAsync(request, ClientResponseWire.EncodeIoctl(ioctl.ControlCode, ioctl.FileId, 1, null, key), token);

        const int chunk = 1024 * 1024;
        request = await peer.ReceiveAsync(CmdQueryInfo, token);
        byte[] info = new byte[24];
        Put64(info.AsSpan(8), chunk + 1);
        await peer.RespondAsync(request, ClientResponseWire.EncodeInfo(info), token);

        request = await peer.ReceiveAsync(CmdIoctl, token);
        ioctl = ClientRequestWire.DecodeIoctl(request.Body);
        ReadOnlySpan<byte> input = ioctl.Input.Span;
        if (ioctl.ControlCode != FSCTLSrvCopychunk || !ioctl.FileId.Equals(CopyDestinationId) || input.Length != 80 ||
            !input[..24].SequenceEqual(key.AsSpan(0, 24)) || U32(input[24..]) != 2 ||
            U64(input[32..]) != long.MaxValue || U64(input[40..]) != (ulong)BoundaryStart || U32(input[48..]) != chunk ||
            U64(input[56..]) != FirstUnsignedOffset + chunk - 1 || U64(input[64..]) != FirstUnsignedOffset + chunk - 2 ||
            U32(input[72..]) != 1)
            throw new InvalidOperationException("Expected two server-copy chunks with unsigned source and destination offsets.");

        byte[] counts = new byte[12];
        Put32(counts, 2);
        Put32(counts.AsSpan(4), 1);
        Put32(counts.AsSpan(8), chunk + 1);
        await peer.RespondAsync(request, ClientResponseWire.EncodeIoctl(ioctl.ControlCode, ioctl.FileId, 1, null, counts), token);
        CheckCopyResult(await copy, chunk + 1, null);
        CheckCopyPosition(source, chunk + 1);
        CheckCopyPosition(destination, BoundaryStart);

        Task close = destination.CloseAsync(token);
        request = await peer.ReceiveAsync(CmdClose, token);
        var response = new CloseResponse();
        await peer.RespondAsync(request, Peer.EncodeBody(response.Append), token);
        await close;
        close = source.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
    }
}
