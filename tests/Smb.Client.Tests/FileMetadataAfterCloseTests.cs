using Smb.Client;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestMetadataAndCopyWaitingForCreditAsync(CancellationToken token)
    {
        foreach (string operation in new[] { "stat", "truncate", "copy", "sync" })
        {
            await TestMetadataAndCopyWaitingForCreditAsync(operation, closeSucceeds: true, token);
            await TestMetadataAndCopyWaitingForCreditAsync(operation, closeSucceeds: false, token);
        }
    }

    private static async Task TestMetadataAndCopyWaitingForCreditAsync(string operation, bool closeSucceeds,
        CancellationToken token)
    {
        const string name = "source.bin", destinationName = "destination.bin";
        const uint size = 7;
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token, verifyClientSignatures: true);
        SmbFile file = await OpenCopyFileAsync(peer, share, name, Peer.FileId, token);
        SmbFile? destination = operation == "copy"
            ? await OpenCopyFileAsync(peer, share, destinationName, CopyDestinationId, token)
            : null;

        var reading = file.ReadAtWithResultAsync(new byte[1], 0, token);
        Message held = await peer.ReceiveReadAsync(0, 1, token);
        if (operation == "stat" && closeSucceeds)
        {
            // Cancel a waiter before the peer makes the only credit available again.
            using var perCall = new CancellationTokenSource();
            Task waiting = file.StatAsync(perCall.Token);
            perCall.Cancel();
            await ExpectPathErrorAsync(waiting, "stat", name, cause =>
                cause is SmbContextException context && context.CancellationToken == perCall.Token);
        }

        (ushort command, Task pending) = operation switch
        {
            "stat" => (CmdQueryInfo, file.StatAsync(token)),
            "truncate" => (CmdSetInfo, file.TruncateAsync(9, token)),
            "sync" => (CmdFlush, file.SyncAsync(token)),
            _ => (CmdIoctl, file.WriteToWithResultAsync(destination!, token))
        };

        Task close = file.CloseAsync(token);
        Message closeRequest = await peer.ReceiveAsync(CmdClose, token);
        var closeFields = new CloseRequest();
        closeFields.Parse(closeRequest.Packet);
        if (closeFields.FileId != Peer.FileId || pending.IsCompleted)
            throw new InvalidOperationException($"Expected CLOSE for the open handle with {operation} waiting for credit.");
        if (closeSucceeds)
        {
            await peer.RespondAsync(closeRequest, Peer.EncodeBody(new CloseResponse().Append), token, creditGrant: 0);
            await close;
        }
        else
        {
            await peer.RespondErrorAsync(closeRequest, StatusAccessDenied, token, creditGrant: 0);
            await ExpectPathErrorAsync(close, "close", name, cause => cause is UnauthorizedAccessException);
        }

        await peer.RespondReadAsync(held, [1], token);
        if (await reading is not { BytesRead: 1, Error: null })
            throw new InvalidOperationException("The held READ did not complete successfully.");

        Message request = await peer.ReceiveAsync(command, token);
        byte[] key = new byte[28];
        key.AsSpan(0, 24).Fill(9);
        WireId actualId;
        byte[] response;
        switch (command)
        {
            case CmdQueryInfo:
                ClientQueryInfoRequest query = ClientRequestWire.DecodeQueryInfo(request.Body);
                if (query is not { InfoType: InfoFile, FileInfoClass: FileAllInformation, InputBufferLength: 0,
                        AdditionalInformation: 0, Flags: 0 })
                    throw new InvalidOperationException("Unexpected file stat request fields.");
                AssertWindow(request, query.OutputBufferLength, 1, Peer.MaxPayload);
                actualId = query.FileId;
                var all = new byte[100];
                Put64(all.AsSpan(48), size);
                response = ClientResponseWire.EncodeInfo(all);
                break;
            case CmdSetInfo:
                ClientSetInfoRequest set = ClientRequestWire.DecodeSetInfo(request.Body);
                if (set is not { InfoType: InfoFile, FileInfoClass: FileEndOfFileInformation, AdditionalInformation: 0 } ||
                    set.Input.Length != 8 || U64(set.Input.Span) != 9)
                    throw new InvalidOperationException("Unexpected truncate request fields.");
                actualId = set.FileId;
                response = ClientResponseWire.EncodeEmpty(CmdSetInfo);
                break;
            case CmdFlush:
                actualId = ClientRequestWire.DecodeFlush(request.Body.Span);
                response = ClientResponseWire.EncodeEmpty(CmdFlush);
                break;
            default:
                ClientIoctlRequest resume = ClientRequestWire.DecodeIoctl(request.Body);
                if (resume is not { ControlCode: FSCTLSrvRequestResumeKey, Flags: 1, InputCount: 0, MaxInputResponse: 0,
                        OutputCount: 0, MaxOutputResponse: 32 })
                    throw new InvalidOperationException("Unexpected copy resume-key request fields.");
                actualId = resume.FileId;
                response = ClientResponseWire.EncodeIoctl(resume.ControlCode, resume.FileId, 1, null, key);
                break;
        }

        // FLUSH captures the file ID before waiting for credit.
        WireId expectedId = closeSucceeds && operation != "sync" ? default : Peer.FileId;
        if (request.Header.CreditCharge != 1 || actualId != expectedId)
            throw new InvalidOperationException($"Unexpected {operation} credit charge or file ID after CLOSE. " +
                $"Expected {Convert.ToHexString(expectedId)}, received {Convert.ToHexString(actualId)}.");
        if (closeSucceeds)
        {
            await peer.RespondErrorAsync(request, StatusInvalidHandle, token);
            if (operation == "copy")
            {
                SmbCopyResult result = await (Task<SmbCopyResult>)pending;
                if (result is not { BytesCopied: -1, Error: SmbLinkException { Operation: "copy", OldPath: name,
                        NewPath: destinationName, InnerException: SmbResponseException { Status: StatusInvalidHandle } } })
                    throw new InvalidOperationException("Expected a copy error for the closed handle.", result.Error);
            }
            else
                await ExpectPathErrorAsync(pending, operation, name, cause => cause is SmbResponseException { Status: StatusInvalidHandle });
            await file.DisposeAsync();
        }
        else
        {
            await peer.RespondAsync(request, response, token);
            if (operation == "stat" && await (Task<SmbFileStat>)pending is not { Name: name, Size: size })
                throw new InvalidOperationException("Unexpected stat result after denied CLOSE.");
            if (operation == "copy")
            {
                await CompleteCreditTimeCopyAsync(peer, key, size, token);
                CheckCopyResult(await (Task<SmbCopyResult>)pending, size, null);
            }
            await pending;
            await DisposeCopyFileAsync(peer, file, Peer.FileId, token);
        }

        if (destination is not null)
            await DisposeCopyFileAsync(peer, destination, CopyDestinationId, token);
    }

    private static async Task CompleteCreditTimeCopyAsync(Peer peer, byte[] key, uint size, CancellationToken token)
    {
        Message request = await peer.ReceiveAsync(CmdQueryInfo, token);
        ClientQueryInfoRequest query = ClientRequestWire.DecodeQueryInfo(request.Body);
        if (query is not { InfoType: InfoFile, FileInfoClass: FileStandardInfoClass, OutputBufferLength: 24 } ||
            query.FileId != Peer.FileId)
            throw new InvalidOperationException("Expected the copy's length query on the source handle.");
        byte[] standard = new byte[24];
        Put64(standard.AsSpan(8), size);
        await peer.RespondAsync(request, ClientResponseWire.EncodeInfo(standard), token);

        request = await peer.ReceiveAsync(CmdIoctl, token);
        ClientIoctlRequest copy = ClientRequestWire.DecodeIoctl(request.Body);
        if (copy is not { ControlCode: FSCTLSrvCopychunk, Flags: 1, MaxOutputResponse: 24 } ||
            copy.FileId != CopyDestinationId ||
            !copy.Input.Span.SequenceEqual(ClientCopyWire.EncodeCopy(key.AsSpan(0, 24), [new ClientCopyChunk(0, 0, size)])))
            throw new InvalidOperationException("Expected a copy chunk from the source to the destination handle.");
        byte[] counts = new byte[12];
        Put32(counts, 1);
        Put32(counts.AsSpan(4), size);
        Put32(counts.AsSpan(8), size);
        await peer.RespondAsync(request, ClientResponseWire.EncodeIoctl(copy.ControlCode, copy.FileId, 1, null, counts), token);
    }

    private static async Task TestFileMetadataAfterCloseAsync(CancellationToken token)
    {
        const string name = @"folder\remote.bin";
        const UnixFileMode readOnly = UnixFileMode.UserRead;
        const long newSize = 9;

        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        using var shareCancellation = new CancellationTokenSource();
        SmbFile file = await OpenAsync(share.WithContext(shareCancellation.Token));
        Stream stream = file;
        var all = new byte[100];
        Put64(all.AsSpan(40), 4096);
        Put64(all.AsSpan(48), 7);
        var fs = new byte[32];
        Put64(fs, 80);
        Put64(fs.AsSpan(8), 20);
        Put64(fs.AsSpan(16), 40);
        Put32(fs.AsSpan(24), 8);
        Put32(fs.AsSpan(28), 512);
        var end = new byte[8];
        Put64(end, newSize);
        var basic = new byte[40];
        Put32(basic.AsSpan(32), (uint)FileAttributes.Archive);
        byte[] attributes = (byte[])basic.Clone();
        Put32(attributes.AsSpan(32), (uint)(FileAttributes.Archive | FileAttributes.ReadOnly));

        await CheckSuccessAsync(Peer.FileId);
        Task setLength = Task.Run(() => stream.SetLength(newSize), token);
        await RespondSetAsync(Peer.FileId, FileEndOfFileInformation, end);
        await setLength;

        Task closing = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await closing;
        await CheckStreamClosedAsync(stream);
        foreach (var truncate in new[] { file.TruncateAsync(-1, token), share.TruncateAsync(name, -1, token) })
        {
            var error = await ExpectExceptionAsync<ArgumentOutOfRangeException>(truncate);
            if (!SmbFileErrors.IsInvalidArgument(error) || error is not { Message: "invalid argument", ParamName: "size", ActualValue: -1L })
                throw new InvalidOperationException("Expected the standalone invalid argument for a negative truncate size.", error);
        }

        Task attempt = file.StatAsync(token);
        await RespondQueryAsync(default, InfoFile, FileAllInformation, null);
        await ExpectStatusAsync(attempt, "stat", StatusInvalidHandle);
        attempt = file.StatFileSystemAsync(token);
        await RespondQueryAsync(default, InfoFilesystem, FileFsFullSizeInformation, null);
        await ExpectStatusAsync(attempt, "statfs", StatusInvalidHandle);
        attempt = file.TruncateAsync(newSize, token);
        await RespondSetAsync(default, FileEndOfFileInformation, end, StatusInvalidHandle);
        await ExpectStatusAsync(attempt, "truncate", StatusInvalidHandle);
        attempt = file.ChmodAsync(readOnly, token);
        await RespondQueryAsync(default, InfoFile, FileBasicInfoClass, null);
        await ExpectStatusAsync(attempt, "chmod", StatusInvalidHandle);
        attempt = file.ChmodAsync(readOnly, token);
        await RespondQueryAsync(default, InfoFile, FileBasicInfoClass, basic);
        await RespondSetAsync(default, FileBasicInfoClass, attributes, StatusNotSupported);
        await ExpectStatusAsync(attempt, "chmod", StatusNotSupported);
        await CheckSuccessAsync(default);

        await CheckCancellationAsync(new CancellationToken(canceled: true));
        shareCancellation.Cancel();
        await CheckCancellationAsync(default);

        await stream.DisposeAsync();
        await CheckDisposedAsync(file);

        SmbFile directlyDisposed = await OpenAsync(share);
        Task dispose = Task.Run(((Stream)directlyDisposed).Dispose, token);
        await peer.RespondCloseAsync(token);
        await dispose;
        await CheckDisposedAsync(directlyDisposed);
        await peer.ExpectNoMessageAsync();

        async Task<SmbFile> OpenAsync(SmbShare view)
        {
            Task<SmbFile> opening = view.OpenAsync(name, token);
            await peer.RespondCreateAsync(token, expectedPath: name);
            return await opening;
        }

        async Task CheckSuccessAsync(WireId id)
        {
            Task<SmbFileStat> stat = file.StatAsync(token);
            await RespondQueryAsync(id, InfoFile, FileAllInformation, all);
            if (await stat is not { Name: "remote.bin", EndOfFile: 7, AllocationSize: 4096 })
                throw new InvalidOperationException("Stat did not return the peer's file metadata.");

            Task<SmbFileSystemInfo> statfs = file.StatFileSystemAsync(token);
            await RespondQueryAsync(id, InfoFilesystem, FileFsFullSizeInformation, fs);
            CheckFileSystemInfo(await statfs, new(512, 8, 80, 40, 20), "handle metadata");

            Task truncate = file.TruncateAsync(newSize, token);
            await RespondSetAsync(id, FileEndOfFileInformation, end);
            await truncate;

            Task chmod = file.ChmodAsync(readOnly, token);
            await RespondQueryAsync(id, InfoFile, FileBasicInfoClass, basic);
            await RespondSetAsync(id, FileBasicInfoClass, attributes);
            await chmod;
        }

        async Task RespondQueryAsync(WireId id, byte type, byte infoClass, byte[]? output)
        {
            Message query = await peer.ReceiveAsync(CmdQueryInfo, token);
            ClientQueryInfoRequest request = ClientRequestWire.DecodeQueryInfo(query.Body);
            if (!request.FileId.Equals(id) || request.InfoType != type || request.FileInfoClass != infoClass)
                throw new InvalidOperationException("Unexpected file ID or information class in QUERY_INFO.");
            if (output is null)
                await peer.RespondErrorAsync(query, StatusInvalidHandle, token);
            else
                await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(output), token);
        }

        async Task RespondSetAsync(WireId id, byte infoClass, byte[] input, uint status = StatusSuccess)
        {
            Message set = await peer.ReceiveAsync(CmdSetInfo, token);
            ClientSetInfoRequest request = ClientRequestWire.DecodeSetInfo(set.Body);
            if (!request.FileId.Equals(id) || request.InfoType != InfoFile || request.FileInfoClass != infoClass ||
                !request.Input.Span.SequenceEqual(input))
                throw new InvalidOperationException("Unexpected file ID, information class or payload in SET_INFO.");
            if (status == StatusSuccess)
                await peer.RespondAsync(set, ClientResponseWire.EncodeEmpty(CmdSetInfo), token);
            else
                await peer.RespondErrorAsync(set, status, token);
        }

        async Task CheckCancellationAsync(CancellationToken callToken)
        {
            foreach ((string operation, Task pending) in MetadataOperations(file, callToken))
            {
                SmbPathException error = await ExpectExceptionAsync<SmbPathException>(pending);
                if (error.Operation != operation || error.Path != name ||
                    error.InnerException is not SmbContextException { IsTimeout: false } cause ||
                    !cause.CancellationToken.IsCancellationRequested)
                    throw new InvalidOperationException($"Unexpected cancellation from {operation}.", error);
            }
        }

        async Task CheckDisposedAsync(SmbFile disposed)
        {
            foreach ((_, Task pending) in MetadataOperations(disposed, token))
                await ExpectExceptionAsync<ObjectDisposedException>(pending);
            await CheckStreamClosedAsync(disposed);
        }

        async Task CheckStreamClosedAsync(Stream closed)
        {
            await ExpectExceptionAsync<ObjectDisposedException>(Task.Run(() => closed.SetLength(newSize), token));
            await ExpectExceptionAsync<ObjectDisposedException>(Task.Run(() => closed.Length, token));
        }

        static (string Operation, Task Attempt)[] MetadataOperations(SmbFile target, CancellationToken cancellationToken) =>
        [
            ("stat", target.StatAsync(cancellationToken)),
            ("statfs", target.StatFileSystemAsync(cancellationToken)),
            ("truncate", target.TruncateAsync(newSize, cancellationToken)),
            ("chmod", target.ChmodAsync(readOnly, cancellationToken))
        ];

        static async Task ExpectStatusAsync(Task pending, string operation, uint status)
        {
            SmbPathException error = await ExpectExceptionAsync<SmbPathException>(pending);
            if (error.Operation != operation || error.Path != name ||
                error.InnerException is not SmbResponseException cause || cause.Status != status)
                throw new InvalidOperationException($"Unexpected status from {operation}.", error);
        }

        static async Task<T> ExpectExceptionAsync<T>(Task pending) where T : Exception
        {
            try
            {
                await pending;
            }
            catch (T error)
            {
                return error;
            }
            throw new InvalidOperationException($"Expected {typeof(T).Name}.");
        }
    }
}
