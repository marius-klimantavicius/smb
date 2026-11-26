using Smb.Client;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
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
