using Smb.Client;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestServerCopyDuringSeekAsync(CancellationToken token)
    {
        const int sourceStart = 2, sourceEnd = 7, targetStart = 3, targetDuringLength = 13, targetDuringCopy = 23;
        await using Peer peer = await Peer.CreateAsync(token);
        SmbSession session = await peer.EstablishSessionAsync(token);
        SmbShare share = await peer.CompleteMountAsync(session.MountAsync("fixture", token), token);
        SmbFile destination = await OpenCopyFileAsync(peer, share, "destination.bin", CopyDestinationId, token);
        SmbFile source = await OpenCopyFileAsync(peer, share, "source.bin", Peer.FileId, token);

        byte[] key = new byte[28];
        key.AsSpan(0, 24).Fill(9);
        byte[] info = new byte[24];
        Put64(info.AsSpan(8), sourceEnd);
        byte[] counts = new byte[12];
        Put32(counts, 1);
        Put32(counts.AsSpan(4), sourceEnd);
        Put32(counts.AsSpan(8), sourceEnd);

        await CheckCopyAsync(() => source.WriteToWithResultAsync(destination, token));
        await CheckCopyAsync(() => destination.ReadFromWithResultAsync(source, token));
        await CheckCopyAsync(() => source.WriteToAsync(destination, token));
        await CheckCopyAsync(() => destination.ReadFromAsync(source, token));
        await CheckCopyAsync(() => ((Stream)source).CopyToAsync(destination, 4096, token), streamCopy: true);

        await DisposeCopyFileAsync(peer, source, Peer.FileId, token);
        await DisposeCopyFileAsync(peer, destination, CopyDestinationId, token);
        Task unmount = share.UnmountAsync(token);
        await peer.RespondAsync(await peer.ReceiveDisconnectAsync(token), ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await unmount;
        Task logoff = session.LogoffAsync(token);
        await peer.RespondAsync(await peer.ReceiveAsync(CmdLogoff, token), ClientResponseWire.EncodeEmpty(CmdLogoff), token);
        await logoff;

        async Task CheckCopyAsync(Func<Task> startCopy, bool streamCopy = false)
        {
            await source.SeekAsync(sourceStart, SeekOrigin.Begin, token);
            await destination.SeekAsync(targetStart, SeekOrigin.Begin, token);
            Task copy = startCopy();

            Message resume = await peer.ReceiveAsync(CmdIoctl, token);
            ClientIoctlRequest request = ClientRequestWire.DecodeIoctl(resume.Body);
            if (request.ControlCode != FSCTLSrvRequestResumeKey || request.FileId != Peer.FileId)
                throw new InvalidOperationException("Expected a resume key request on the source handle.");
            await peer.RespondAsync(resume, ClientResponseWire.EncodeIoctl(request.ControlCode, request.FileId, 1, null, key), token);

            Message length = await peer.ReceiveAsync(CmdQueryInfo, token);
            ClientQueryInfoRequest query = ClientRequestWire.DecodeQueryInfo(length.Body);
            if (query.FileId != Peer.FileId || query is not { InfoType: InfoFile, FileInfoClass: FileStandardInfoClass })
                throw new InvalidOperationException("Expected FileStandardInformation on the source handle.");

            // Both seeks are local. An unlocked handle completes the call synchronously.
            Task<long> sourceSeek = source.SeekAsync(0, SeekOrigin.Current, token);
            Task<long> targetSeek = destination.SeekAsync(targetDuringLength, SeekOrigin.Begin, token);
            if (sourceSeek.IsCompleted)
                throw new InvalidOperationException("The source seek completed during the length query.");
            if (targetSeek.IsCompleted == streamCopy)
                throw new InvalidOperationException("The destination seek must wait only for a Stream copy.");
            if (!streamCopy)
                CheckCopyCount(await targetSeek, targetDuringLength);
            await peer.RespondAsync(length, ClientResponseWire.EncodeInfo(info), token);

            Message chunk = await peer.ReceiveAsync(CmdIoctl, token);
            request = ClientRequestWire.DecodeIoctl(chunk.Body);
            if (request.ControlCode != FSCTLSrvCopychunk || request.FileId != CopyDestinationId ||
                !request.Input.Span.SequenceEqual(ClientCopyWire.EncodeCopy(key.AsSpan(0, 24),
                    [new ClientCopyChunk(sourceStart, streamCopy ? targetStart : targetDuringLength, sourceEnd)])))
                throw new InvalidOperationException("COPYCHUNK did not use the expected source and destination offsets.");
            if (sourceSeek.IsCompleted || (streamCopy && targetSeek.IsCompleted))
                throw new InvalidOperationException("A queued seek completed before the COPYCHUNK reply.");
            if (!streamCopy)
            {
                Task<long> laterSeek = destination.SeekAsync(targetDuringCopy, SeekOrigin.Begin, token);
                if (!laterSeek.IsCompleted)
                    throw new InvalidOperationException("The destination seek waited for the COPYCHUNK reply.");
                CheckCopyCount(await laterSeek, targetDuringCopy);
            }
            await peer.RespondAsync(chunk, ClientResponseWire.EncodeIoctl(request.ControlCode, request.FileId, 1, null, counts), token);

            await copy;
            if (copy is Task<SmbCopyResult> counted)
                CheckCopyResult(await counted, sourceEnd, null);
            else if (copy is Task<long> count)
                CheckCopyCount(await count, sourceEnd);
            CheckCopyCount(await sourceSeek, sourceEnd);
            CheckCopyCount(await targetSeek, targetDuringLength);
            await CheckCopyPositionsAsync(source, sourceEnd, destination, streamCopy ? targetDuringLength : targetDuringCopy, token);
        }
    }
}
