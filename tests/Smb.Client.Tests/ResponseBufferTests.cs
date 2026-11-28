using System.Buffers;
using System.Globalization;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Smb.Authentication;
using Smb.Client;
using Smb.Cryptography;
using Smb.Transport;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

public sealed partial class ResponseBufferTests
{
    [Fact]
    public static Task SessionLogoffRetryAsync() => RunScenarioAsync(TestSessionLogoffRetryAsync);

    [Fact]
    public static Task LogoffCloseErrorAsync() => RunScenarioAsync(TestLogoffCloseErrorAsync);

    [Fact]
    public static Task ShareReadFileReferenceAsync() => RunScenarioAsync(TestShareReadFileReferenceAsync);

    [Fact]
    public static Task WholeFileCloseContextAsync() => RunScenarioAsync(TestWholeFileCloseContextAsync);

    [Fact]
    public static void ShareReadFileCapacity() => TestShareReadFileCapacity();

    [Fact]
    public static Task ShareReadFileLargeSizeHintAsync() => RunScenarioAsync(TestShareReadFileLargeSizeHintAsync);

    [Fact]
    public static Task ShareCleanupAsync() => RunScenarioAsync(TestShareCleanupAsync);

    [Fact]
    public static Task CancelDuringFlushAsync() => RunScenarioAsync(TestCancelDuringFlushAsync);

    [Fact]
    public static Task ShareEnumerationAsync() => RunScenarioAsync(TestShareEnumerationAsync);

    [Fact]
    public static Task MountPathsAsync() => RunScenarioAsync(TestMountPathsAsync);

    [Fact]
    public static void DfsReferralWire() => TestDfsReferralWire();

    [Fact]
    public static Task DfsNamespaceAsync() => RunScenarioAsync(TestDfsNamespaceAsync);

    [Fact]
    public static Task UncDiscoveryAsync() => RunScenarioAsync(TestUncDiscoveryAsync);

    [Fact]
    public static Task ExplicitUnmountAsync() => RunScenarioAsync(TestExplicitUnmountAsync);

    [Fact]
    public static Task ShareOperationsAfterUnmountAsync() => RunScenarioAsync(TestShareOperationsAfterUnmountAsync);

    [Fact]
    public static Task UnmountCancellationAndDisposalAsync() => RunScenarioAsync(TestUnmountCancellationAndDisposalAsync);

    [Fact]
    public static Task NegotiatedFileOutputBufferBoundsAsync() => RunScenarioAsync(TestNegotiatedFileOutputBufferBoundsAsync);

    [Fact]
    public static Task ReadLinkResultAsync() => RunScenarioAsync(TestReadLinkResultAsync);

    [Fact]
    public static Task WriteFileRetriesAsync() => RunScenarioAsync(TestWriteFileRetriesAsync);

    [Fact]
    public static Task CanceledSequentialIoAsync() => RunScenarioAsync(TestCanceledSequentialIoAsync);

    [Fact]
    public static Task TransportEofAsync() => RunScenarioAsync(TestTransportEofAsync);

    [Fact]
    public static Task WritePositionAsync() => RunScenarioAsync(TestWritePositionAsync);

    [Fact]
    public static Task WriteStringRetriesAsync() => RunScenarioAsync(TestWriteStringRetriesAsync);

    [Fact]
    public static Task FileIoResultsAsync() => RunScenarioAsync(TestFileIoResultsAsync);

    [Fact]
    public static Task FileIoResultCancellationAndTransportAsync() => RunScenarioAsync(TestFileIoResultCancellationAndTransportAsync);

    [Fact]
    public static Task FileReadAtTransportEndAsync() => RunScenarioAsync(TestFileReadAtTransportEndAsync);

    [Fact]
    public static Task CopyResultsAsync() => RunScenarioAsync(TestCopyResultsAsync);

    [Fact]
    public static Task CrossConnectionCopyAsync() => RunScenarioAsync(TestCrossConnectionCopyAsync);

    [Fact]
    public static Task ServerCopyDuringSeekAsync() => RunScenarioAsync(TestServerCopyDuringSeekAsync);

    [Fact]
    public static Task SameHandleCopyAsync() => RunScenarioAsync(TestSameHandleCopyAsync);

    [Fact]
    public static Task DirectoryAdapterCopyDispatchAsync() => RunScenarioAsync(TestDirectoryAdapterCopyDispatchAsync);

    [Fact]
    public static Task CopyContextAsync() => RunScenarioAsync(TestCopyContextAsync);

    [Fact]
    public static Task NegativeOffsetIoAsync() => RunScenarioAsync(TestNegativeOffsetIoAsync);

    [Fact]
    public static Task OffsetBoundaryIoAsync() => RunScenarioAsync(TestOffsetBoundaryIoAsync);

    [Fact]
    public static Task OffsetBoundaryServerCopyAsync() => RunScenarioAsync(TestOffsetBoundaryServerCopyAsync);

    [Fact]
    public static Task SeekAndSyncAsync() => RunScenarioAsync(TestSeekAndSyncAsync);

    [Fact]
    public static Task FileCloseAsync() => RunScenarioAsync(TestFileCloseAsync);

    [Fact]
    public static Task FileCloseDuringReadAsync() => RunScenarioAsync(TestFileCloseDuringReadAsync);

    [Fact]
    public static Task CloseBetweenIoChunksAsync() => RunScenarioAsync(TestCloseBetweenIoChunksAsync);

    [Fact]
    public static Task AbandonedFilesAsync() => RunScenarioAsync(TestAbandonedFilesAsync);

    [Fact]
    public static Task FileMetadataAfterCloseAsync() => RunScenarioAsync(TestFileMetadataAfterCloseAsync);

    [Fact]
    public static Task MetadataAndCopyWaitingForCreditAsync() => RunScenarioAsync(TestMetadataAndCopyWaitingForCreditAsync);

    [Fact]
    public static Task DialTransportOwnershipAsync() => RunScenarioAsync(TestDialTransportOwnershipAsync);

    [Fact]
    public static Task DeadlinesAsync() => RunScenarioAsync(TestDeadlinesAsync);

    [Fact]
    public static Task CanceledClientOperationsAsync() => RunScenarioAsync(TestCanceledClientOperationsAsync);

    [Fact]
    public static Task FileTimesAsync() => RunScenarioAsync(TestFileTimesAsync);

    [Fact]
    public static Task FileSystemInfoAsync() => RunScenarioAsync(TestFileSystemInfoAsync);

    [Fact]
    public static Task CreateSymbolicLinkAsync() => RunScenarioAsync(TestCreateSymbolicLinkAsync);

    [Fact]
    public static Task PathOperationCancellationAsync() => RunScenarioAsync(TestPathOperationCancellationAsync);

    [Fact]
    public static Task DirectoryEndAndGlobCancellationAsync() => RunScenarioAsync(TestDirectoryEndAndGlobCancellationAsync);

    [Fact]
    public static Task DirectoryBufferAsync() => RunScenarioAsync(TestDirectoryBufferAsync);

    [Fact]
    public static Task CloseBetweenDirectoryPagesAsync() => RunScenarioAsync(TestCloseBetweenDirectoryPagesAsync);

    [Fact]
    public static Task DirFsGlobAsync() => RunScenarioAsync(TestDirFsGlobAsync);

    [Fact]
    public static Task CreateDirectoryAllCancellationAsync() => RunScenarioAsync(TestCreateDirectoryAllCancellationAsync);

    [Fact]
    public static Task CreateDirectoryAllRecheckAsync() => RunScenarioAsync(TestCreateDirectoryAllRecheckAsync);

    [Fact]
    public static Task CreateDirectoryAllExistingFileAsync() => RunScenarioAsync(TestCreateDirectoryAllExistingFileAsync);

    [Fact]
    public static Task MkdirCloseCancellationAsync() => RunScenarioAsync(TestMkdirCloseCancellationAsync);

    [Fact]
    public static Task MetadataCloseContextAsync() => RunScenarioAsync(TestMetadataCloseContextAsync);

    [Fact]
    public static Task RemoveAllAtEndOfDirectoryAsync() => RunScenarioAsync(TestRemoveAllAtEndOfDirectoryAsync);

    [Fact]
    public static Task FileErrorPredicatesAsync() => RunScenarioAsync(TestFileErrorPredicatesAsync);

    [Fact]
    public static Task RemoveAllTransportErrorAsync() => RunScenarioAsync(TestRemoveAllTransportErrorAsync);

    [Fact]
    public static Task RemoveAllCancellationAsync() => RunScenarioAsync(TestRemoveAllCancellationAsync);

    [Fact]
    public static Task RemoveChmodRetryAsync() => RunScenarioAsync(TestRemoveChmodRetryAsync);

    [Fact]
    public static Task RenameAndRemoveWireAsync() => RunScenarioAsync(TestRenameAndRemoveWireAsync);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public static Task CancelReadAsync(bool statusPending) =>
        RunScenarioAsync(token => TestCancelReadAsync(statusPending, token));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public static Task GrantedTransactWindowAsync(bool useNegotiatedFileOutputSizes) =>
        RunScenarioAsync(token => TestGrantedTransactWindowAsync(token, useNegotiatedFileOutputSizes));

    private static async Task RunScenarioAsync(Func<CancellationToken, Task> scenario,
        [CallerArgumentExpression(nameof(scenario))] string name = "")
    {
        const int timeoutSeconds = 15;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
        try
        {
            // Also bound awaits on client operations that don't take the fixture token.
            await scenario(timeout.Token).WaitAsync(timeout.Token);
            timeout.Token.ThrowIfCancellationRequested();
        }
        catch (OperationCanceledException error) when (timeout.IsCancellationRequested)
        {
            throw new TimeoutException($"Response-buffer scenario '{name}' exceeded its {timeoutSeconds}-second timeout.", error);
        }
        catch (Exception error)
        {
            throw new InvalidOperationException($"Response-buffer scenario '{name}' failed.", error);
        }
    }

    private static async Task TestRenameAndRemoveWireAsync(CancellationToken token)
    {
        const string source = "./départ/ancien.txt", destination = "././données/水📄.txt";
        const string normalizedSource = @"départ\ancien.txt", normalizedDestination = @"données\水📄.txt";
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);

        foreach (var status in new[] { StatusSuccess, StatusObjectNameCollision })
        {
            var rename = share.RenameAsync(source, destination, token);
            await peer.RespondCreateAsync(token, expectedPath: normalizedSource);
            await RespondSetAsync("share-rename", status);
            await peer.RespondCloseAsync(token);
            if (status == StatusSuccess)
            {
                await rename;
                continue;
            }
            try
            {
                await rename;
                throw new InvalidOperationException("Renaming onto an existing file succeeded.");
            }
            catch (SmbLinkException error) when (error.Operation == "rename" &&
                error.OldPath == normalizedSource && error.NewPath == normalizedDestination &&
                error.InnerException is SmbAlreadyExistsException { Status: StatusObjectNameCollision }) { }
        }

        var remove = share.RemoveAsync(destination, token);
        await peer.RespondCreateAsync(token, expectedPath: normalizedDestination);
        await RespondSetAsync("share-remove", StatusSuccess);
        await peer.RespondCloseAsync(token);
        await remove;

        async Task RespondSetAsync(string vector, uint status)
        {
            var set = await peer.ReceiveAsync(CmdSetInfo, token);
            if (!set.Body.Span.SequenceEqual(PacketCodecTests.Body(vector).Span))
                throw new InvalidOperationException($"{vector} SET_INFO differs from pinned Go: {Convert.ToHexString(set.Body.Span)}");
            if (status == StatusSuccess)
                await peer.RespondAsync(set, ClientResponseWire.EncodeEmpty(CmdSetInfo), token);
            else
                await peer.RespondErrorAsync(set, status, token);
        }
    }

    private static async Task TestCreateDirectoryAllCancellationAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        var canceled = share.WithContext(cancellation.Token);
        const string nested = "./top/inner/leaf/";
        const string normalized = "top\\inner\\leaf\\";

        await ExpectCancellationAsync(canceled.CreateDirectoryAllAsync("single"), "mkdir", "single", cancellation.Token);
        await ExpectCancellationAsync(canceled.CreateDirectoryAllAsync(nested), "mkdir", "top", cancellation.Token);
        await ExpectCancellationAsync(canceled.CreateDirectoryAllAsync("top//leaf"), "mkdir", "top\\", cancellation.Token);
        var deepPath = "top" + string.Concat(Enumerable.Repeat("/a", 12_000));
        await ExpectCancellationAsync(canceled.CreateDirectoryAllAsync(deepPath), "mkdir", "top", cancellation.Token);
        await ExpectCancellationAsync(share.CreateDirectoryAllAsync(nested, cancellationToken: cancellation.Token),
            "stat", normalized, cancellation.Token);
        await ExpectCancellationAsync(canceled.CreateDirectoryAllAsync(nested, cancellationToken: cancellation.Token),
            "stat", normalized, cancellation.Token);
        await peer.ExpectNoMessageAsync();

        using var duringStat = new CancellationTokenSource();
        var pending = share.WithContext(duringStat.Token).CreateDirectoryAllAsync(nested);
        var request = await peer.ReceiveAsync(CmdCreate, token);
        var stat = ClientRequestWire.DecodeCreate(request.Body);
        if (stat.Name != normalized || stat.CreateDisposition != FileOpen)
            throw new InvalidOperationException("Expected MkdirAll to stat the full path first.");
        duringStat.Cancel();
        await ExpectCancellationAsync(pending, "mkdir", "top", duringStat.Token);
        await peer.ExpectNoMessageAsync();

        static async Task ExpectCancellationAsync(Task operation, string expectedOperation, string expectedPath,
            CancellationToken expectedToken)
        {
            try
            {
                await operation;
            }
            catch (SmbPathException error) when (error.Operation == expectedOperation && error.Path == expectedPath &&
                error.InnerException is SmbContextException cause && cause.CancellationToken == expectedToken)
            {
                return;
            }
            throw new InvalidOperationException($"Expected {expectedOperation} cancellation for '{expectedPath}'.");
        }
    }

    private static async Task TestCreateDirectoryAllExistingFileAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        foreach (var path in new[] { "./data/report", "./data/report/child" })
        {
            var create = share.CreateDirectoryAllAsync(path, cancellationToken: token);
            if (path.EndsWith("/child", StringComparison.Ordinal))
                await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, token), StatusObjectPathNotFound, token);
            await peer.RespondCreateAsync(token, attributes: FileAttributes.Normal, expectedPath: @"data\report");
            await peer.RespondCloseAsync(token);
            try
            {
                await create;
                throw new InvalidOperationException("MkdirAll accepted a regular file.");
            }
            catch (SmbPathException error) when (error.Operation == "mkdir" && error.Path == @"data\report")
            {
                if (OperatingSystem.IsWindows()
                    ? error.InnerException is not DirectoryNotFoundException
                    : error.InnerException is not IOException { HResult: 20, Message: "not a directory" })
                    throw new InvalidOperationException("Expected the local not-a-directory error.", error);
            }
        }
        await peer.ExpectNoMessageAsync();
    }

    private static async Task TestCreateDirectoryAllRecheckAsync(CancellationToken token)
    {
        foreach (var perCall in new[] { false, true })
        {
            await using var peer = await Peer.CreateAsync(token);
            var share = await peer.MountAsync(token);
            using var cancellation = new CancellationTokenSource();
            var create = perCall
                ? share.CreateDirectoryAllAsync("leaf", cancellationToken: cancellation.Token)
                : share.WithContext(cancellation.Token).CreateDirectoryAllAsync("leaf");

            await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, token), StatusObjectNameNotFound, token);
            await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, token), StatusObjectNameCollision, token);
            var recheck = ClientRequestWire.DecodeCreate((await peer.ReceiveAsync(CmdCreate, token)).Body);
            if (recheck.Name != "leaf" || recheck.CreateDisposition != FileOpen ||
                (recheck.CreateOptions & ClientFileWire.OpenReparsePoint) == 0)
                throw new InvalidOperationException("Expected Lstat after the name collision.");
            cancellation.Cancel();
            try
            {
                await create;
            }
            catch (SmbPathException error) when (error.Path == "leaf" &&
                (perCall ? error.Operation == "stat" && error.InnerException is SmbContextException cause &&
                           cause.CancellationToken == cancellation.Token
                         : error.Operation == "mkdir" && error.InnerException is SmbAlreadyExistsException))
            {
                continue;
            }
            throw new InvalidOperationException("Unexpected MkdirAll result after the canceled recheck.");
        }
    }

    private static async Task TestRemoveAllAtEndOfDirectoryAsync(CancellationToken token)
    {
        const uint directoryNotEmpty = 0xC0000101;
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        var remove = share.RemoveAllAsync("directory", token);
        await peer.RespondCreateAsync(token);
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdSetInfo, token), directoryNotEmpty, token);
        await peer.RespondCloseAsync(token);

        // Lstat still sees the directory after its last child disappears.
        await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory);
        await peer.RespondCloseAsync(token);
        await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory);
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdQueryDirectory, token), StatusNoMoreFiles, token);
        await peer.RespondCloseAsync(token);

        await peer.RespondCreateAsync(token);
        await peer.RespondAsync(await peer.ReceiveAsync(CmdSetInfo, token), ClientResponseWire.EncodeEmpty(CmdSetInfo), token);
        await peer.RespondCloseAsync(token);
        await remove;
    }

    private static async Task TestDirectoryEndAndGlobCancellationAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        var canceled = share.WithContext(new CancellationToken(canceled: true));
        foreach (var pattern in new[] { "a.txt", "*.txt" })
        {
            if ((await canceled.GlobAsync(pattern)).Count != 0)
                throw new InvalidOperationException($"Canceled lookup yielded matches for {pattern}.");
        }

        var open = share.DirFS("").OpenAsync("directory", token);
        await peer.RespondCreateAsync(token);
        var directory = await open;
        var page = directory.ReadDirectoryNamesAsync(2, token);
        var query = await peer.ReceiveAsync(CmdQueryDirectory, token);
        var name = Utf16("a.txt");
        var entry = new byte[FileDirInfoMinSize + name.Length];
        Put32(entry.AsSpan(60), (uint)name.Length);
        name.CopyTo(entry, FileDirInfoMinSize);
        await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(entry), token);
        query = await peer.ReceiveAsync(CmdQueryDirectory, token);
        await peer.RespondErrorAsync(query, StatusNoMoreFiles, token);
        if ((await page).Single() != "a.txt")
            throw new InvalidOperationException("The final partial page lost its entry.");

        await ExpectEndOfDirectoryAsync(directory.ReadDirectoryAsync(1, token));
        await ExpectEndOfDirectoryAsync(directory.ReadDirectoryNamesAsync(1, token));
        if ((await directory.ReadDirectoryAsync(0, token)).Count != 0 ||
            (await directory.ReadDirectoryNamesAsync(-1, token)).Count != 0)
            throw new InvalidOperationException("A full read repeated entries after reaching the end.");
        var close = directory.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;

        static async Task ExpectEndOfDirectoryAsync(Task read)
        {
            try { await read; }
            catch (EndOfStreamException) { return; }
            throw new InvalidOperationException("A paged read failed to signal the end of the directory.");
        }
    }

    private static async Task TestWritePositionAsync(CancellationToken token)
    {
        const string name = "remote.bin";
        const uint diskFull = 0xC000007F;
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        var open = share.OpenFileAsync(name, FileMode.Open, FileAccess.Write, cancellationToken: token);
        await peer.RespondCreateAsync(token);
        var file = await open;
        if (!file.CanWrite)
            throw new InvalidOperationException("Expected a writable file handle.");
        file.Position = 5;

        Task write = file.WriteStringAsync("ab", token);
        var request = await peer.ReceiveAsync(CmdWrite, token);
        var fields = ClientRequestWire.DecodeWrite(request.Body);
        if (fields.Offset != 5 || !fields.Data.Span.SequenceEqual("ab"u8))
            throw new InvalidOperationException("Expected the sequential WRITE at offset 5.");
        await peer.RespondAsync(request, ClientResponseWire.EncodeWrite(1, 0), token);
        request = await peer.ReceiveAsync(CmdWrite, token);
        fields = ClientRequestWire.DecodeWrite(request.Body);
        if (fields.Offset != 6 || !fields.Data.Span.SequenceEqual("b"u8))
            throw new InvalidOperationException("Expected the remaining byte to be written at offset 6.");
        await peer.RespondErrorAsync(request, diskFull, token);
        var error = await ExpectWriteErrorAsync<SmbResponseException>(write, file, position: 4);
        if (error.Status != diskFull)
            throw new InvalidOperationException("Expected STATUS_DISK_FULL from the sequential write.");

        await peer.Client.DisposeAsync();
        file.Position = 5;
        byte[] data = [1];
        await ExpectWriteErrorAsync<SmbTransportException>(file.WriteAtAsync(data, 17, token).AsTask(), file, position: 5);
        await file.WriteAsync(ReadOnlyMemory<byte>.Empty, token);
        if (file.Position != 5)
            throw new InvalidOperationException("An empty sequential write changed the position.");

        await ExpectWriteErrorAsync<SmbTransportException>(file.WriteAsync(data, token).AsTask(), file, position: 4);
        file.Position = 5;
        await ExpectWriteErrorAsync<SmbTransportException>(file.WriteStringAsync("a", token), file, position: 4);
    }

    private static async Task<T> ExpectWriteErrorAsync<T>(Task write, SmbFile file, long position) where T : Exception
    {
        try
        {
            await write;
        }
        catch (SmbPathException error) when (error.Operation == "write" && error.Path == file.Name && error.InnerException is T cause)
        {
            if (file.Position != position)
                throw new InvalidOperationException($"Expected position {position} after {typeof(T).Name}, got {file.Position}.", error);
            return cause;
        }
        throw new InvalidOperationException($"Expected a write failure caused by {typeof(T).Name}.");
    }

    private static async Task TestWriteStringRetriesAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token, ioLimit: 2);
        var open = share.OpenFileAsync("remote.bin", FileMode.Open, FileAccess.Write, cancellationToken: token);
        await peer.RespondCreateAsync(token);
        var file = await open;
        file.Position = 5;

        var write = file.WriteStringAsync("éAB", token);
        await peer.RespondWriteAsync(5, [0xc3, 0xa9], 0, token);
        var retry = peer.ReceiveWriteAsync(5, [0xc3, 0xa9], token);
        if (await Task.WhenAny(write, retry) == write)
            throw new InvalidOperationException("The string write completed before retrying a zero-byte reply.", write.Exception);
        await peer.RespondAsync(await retry, ClientResponseWire.EncodeWrite(1, 0), token);
        await peer.RespondWriteAsync(6, [0xa9, (byte)'A'], 1, token);
        await peer.RespondWriteAsync(7, [(byte)'A', (byte)'B'], 2, token);
        if (await write != 4 || file.Position != 9)
            throw new InvalidOperationException("The string write returned the wrong UTF-8 byte count or position.");

        Stream stream = file;
        var streamWrite = stream.WriteAsync(new byte[] { 1 }, token).AsTask();
        await peer.RespondWriteAsync(9, [1], 0, token);
        await ExpectWriteErrorAsync<SmbInvalidResponseException>(streamWrite, file, position: 8);
        file.Position = 9;

        var close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
        if (await file.WriteStringAsync("", token) != 0 || await file.SeekAsync(0, SeekOrigin.Current, token) != 9)
            throw new InvalidOperationException("An empty string write after explicit close changed the file position.");
        write = file.WriteStringAsync("A", token);
        await peer.RespondErrorAsync(await peer.ReceiveWriteAsync(9, [(byte)'A'], token, default(WireId)), InvalidHandle, token);
        await ExpectPathErrorAsync(write, "write", file.Name, error => error is SmbResponseException { Status: InvalidHandle });
        if (await file.SeekAsync(0, SeekOrigin.Current, token) != 8)
            throw new InvalidOperationException("The failed string write after explicit close moved the wrong number of bytes.");

        await file.DisposeAsync();
        try
        {
            await file.WriteStringAsync("A", token);
            throw new InvalidOperationException("Expected string writes to reject a disposed file.");
        }
        catch (ObjectDisposedException)
        {
        }
        await peer.ExpectNoMessageAsync();
    }

    private static async Task TestShareReadFileReferenceAsync(CancellationToken token)
    {
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "read-file.tsv")))
        {
            if (line.StartsWith('#'))
                continue;
            var fixture = line.Split('\t');
            var scenario = fixture[0];
            var creditBalance = ushort.Parse(fixture[1], CultureInfo.InvariantCulture);
            var advertisedSize = ulong.Parse(fixture[2], CultureInfo.InvariantCulture);
            var closeStatus = uint.Parse(fixture[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture);

            await using var peer = await Peer.CreateAsync(token, creditBalance);
            var share = await peer.MountAsync(token);
            const string name = "remote.bin";
            var read = share.ReadFileAsync(name, token);
            var open = await peer.ReceiveAsync(CmdCreate, token);
            var create = ClientRequestWire.DecodeCreate(open.Body);
            if (create.Name != name || create.DesiredAccess != ClientFileWire.GenericRead || create.CreateDisposition != FileOpen)
                throw new InvalidOperationException($"{scenario} did not open the existing file for reading.");
            await peer.RespondCreateAsync(open, token, advertisedSize, creditBalance);
            var reads = fixture[4].Split(',');
            for (var i = 0; i < reads.Length; i++)
            {
                var fields = reads[i].Split(':');
                var offset = ulong.Parse(fields[0], CultureInfo.InvariantCulture);
                var length = uint.Parse(fields[1], CultureInfo.InvariantCulture);
                var charge = ushort.Parse(fields[2], CultureInfo.InvariantCulture);
                var reply = int.Parse(fields[3], CultureInfo.InvariantCulture);
                var message = await peer.ReceiveReadAsync(offset, length, token);
                if (message.Header.CreditCharge != charge)
                    throw new InvalidOperationException($"{scenario} READ {i} used {message.Header.CreditCharge} credits, expected {charge}.");
                if (reply < 0)
                {
                    var status = reply switch
                    {
                        -2 => StatusEndOfFile,
                        -3 => StatusAccessDenied,
                        _ => throw new InvalidDataException($"Unknown READ reply {reply}."),
                    };
                    await peer.RespondErrorAsync(message, status, token, charge);
                }
                else
                {
                    var data = new byte[reply];
                    for (var j = 0; j < data.Length; j++)
                        data[j] = (byte)(j + i * 31);
                    await peer.RespondReadAsync(message, data, token, creditGrant: charge);
                }
            }
            await peer.RespondCloseAsync(token, closeStatus);

            var result = "ok";
            ReadOnlyMemory<byte> contents;
            try
            {
                contents = await read;
            }
            catch (SmbPathException error) when (error.Operation == "read" && error.Path == name &&
                error.InnerException is UnauthorizedAccessException
                { InnerException: SmbResponseException { Status: StatusAccessDenied } })
            {
                result = "denied";
                contents = error.PartialData;
            }
            var expectedLength = int.Parse(fixture[5], CultureInfo.InvariantCulture);
            var digest = Convert.ToHexStringLower(SHA256.HashData(contents.Span));
            if (result != fixture[7] || contents.Length != expectedLength || digest != fixture[6])
                throw new InvalidOperationException($"{scenario} did not return the reference data and error.");
        }
    }

    private static void TestShareReadFileCapacity()
    {
        const long max32 = int.MaxValue;
        var is32Bit = IntPtr.Size == 4;
        (long Size, long Capacity)[] cases =
        [
            (long.MinValue + 1023, is32Bit ? 1024 : 512),
            (-(1L << 32) + 1023, is32Bit ? 1024 : 512),
            ((long)int.MinValue - 1, 512),
            ((long)int.MinValue - 2, is32Bit ? max32 : 512),
            (max32 - 2, max32 - 1),
            (max32 - 1, max32),
            (max32, is32Bit ? max32 : max32 + 1),
            (max32 + 1, is32Bit ? max32 : max32 + 2),
            (long.MaxValue - 1, is32Bit ? max32 : long.MaxValue),
            (long.MaxValue, 512),
        ];
        foreach (var (size, expected) in cases)
        {
            var capacity = SmbShare.GetInitialReadFileCapacity(size);
            if (capacity != expected)
                throw new InvalidOperationException($"Expected {expected} for size {size} in a {IntPtr.Size * 8}-bit process, got {capacity}.");
        }
    }

    private static async Task TestShareReadFileLargeSizeHintAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        var read = share.ReadFileAsync("remote.bin", token);
        await peer.RespondCreateAsync(token, size: long.MaxValue - 1);
        const uint length = CreditAccount.PayloadPerCredit;
        await peer.RespondReadAsync(await peer.ReceiveReadAsync(0, length, token), [1, 2], token);
        await peer.RespondErrorAsync(await peer.ReceiveReadAsync(2, length, token), StatusEndOfFile, token);
        await peer.RespondCloseAsync(token);
        if (!(await read).AsSpan().SequenceEqual(new byte[] { 1, 2 }))
            throw new InvalidOperationException("ReadFile did not return the data reported with an excessive size hint.");
    }

    private static async Task TestCancelReadAsync(bool statusPending, CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        byte[] canceledBuffer = [1, 1, 1];
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        var canceled = ReadAsync(peer.Client, canceledBuffer, cancellation.Token);
        var delayed = await peer.ReceiveAsync(CmdRead, token);
        if (statusPending)
            await peer.RespondAsync(delayed, Request(9, 9), token, status: StatusPending, asyncId: 19);
        else
        {
            cancellation.Cancel();
            await ExpectCanceledAsync(canceled);
        }

        var actual = new byte[3];
        var next = ReadAsync(peer.Client, actual, token);
        var live = await peer.ReceiveAsync(CmdRead, token);
        if (statusPending)
        {
            // This request already consumed the interim credit.
            cancellation.Cancel();
            await ExpectCanceledAsync(canceled);
        }

        // The following request cannot use a credit from the canceled request's late reply.
        await peer.RespondReadAsync(delayed, [5, 6, 7], token, asyncId: statusPending ? 19UL : 0);
        var queued = ReadAsync(peer.Client, new byte[1], token);
        await peer.ExpectNoMessageAsync();
        await peer.RespondReadAsync(live, [8, 9, 10], token);
        var received = await next;
        var final = await peer.ReceiveAsync(CmdRead, token);
        await peer.RespondReadAsync(final, [11], token);
        await queued;

        if (received.ReadLength != 3 || !received.Packet.IsEmpty ||
            !actual.AsSpan().SequenceEqual(new byte[] { 8, 9, 10 }) ||
            !canceledBuffer.AsSpan().SequenceEqual(new byte[] { 1, 1, 1 }))
            throw new InvalidOperationException("The canceled read reply did not preserve caller buffer ownership.");
    }

    private static async Task TestCancelDuringFlushAsync(CancellationToken token)
    {
        var requests = new Pipe(new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1,
            useSynchronizationContext: false));
        var replies = new Pipe();
        var transport = new DirectTcpConnection(replies.Reader, requests.Writer, DirectTcpRole.Client);
        var server = new DirectTcpConnection(requests.Reader, replies.Writer, DirectTcpRole.Server);
        await using var peer = new Peer(new ClientConnection(transport, maxCredits: 1), server);
        var share = await peer.MountAsync(token);
        var open = share.OpenAsync("remote.bin", token);
        await peer.RespondCreateAsync(token);
        var file = await open;

        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        var read = file.ReadAtAsync(new byte[1], 0, cancellation.Token).AsTask();
        using (var frame = await server.ReadRequiredMessageAsync(token))
        {
            var header = new Header();
            header.Parse(frame.GetPayloadMemory().Span);
            if (header.Command != CmdRead)
                throw new InvalidOperationException("Expected a READ from the open file.");
            // Holding the frame leaves its flush pending until the peer releases the pipe buffer.
            cancellation.Cancel();
            await ExpectCanceledAsync(read.WaitAsync(token));
        }
        var close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
    }

    private static async Task TestShareCleanupAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);

        foreach (var cancelShare in new[] { false, true })
        {
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var view = cancelShare ? share.WithContext(cancellation.Token) : share;
            var read = view.ReadFileAsync("remote.bin", cancelShare ? default : cancellation.Token);
            await peer.RespondCreateAsync(token);
            byte[] prefix = [1, 2];
            await peer.RespondReadAsync(await peer.ReceiveReadAsync(0, 512, token), prefix, token);
            var pending = await peer.ReceiveReadAsync(2, 510, token);
            cancellation.Cancel();
            if (!cancelShare)
                await peer.RespondCloseAsync(token);
            await ExpectPathErrorAsync(read.WaitAsync(token), "read", "remote.bin", error =>
                error is SmbContextException canceled && canceled.CancellationToken == cancellation.Token);
            await peer.ExpectNoMessageAsync();
            await peer.RespondErrorAsync(pending, StatusAccessDenied, token);
            if (read.Exception?.InnerException is not SmbPathException error ||
                !error.PartialData.Span.SequenceEqual(prefix))
                throw new InvalidOperationException("The canceled whole-file read did not expose the completed data.");
        }

        foreach (var globQuery in new[] { false, true })
        {
            foreach (var cancelShare in new[] { true, false })
            {
                using var source = new CancellationTokenSource();
                var view = cancelShare ? share.WithContext(source.Token) : share;
                var callToken = cancelShare ? default : source.Token;
                Task read = globQuery
                    ? view.GlobAsync(@"entries\*", callToken)
                    : view.ReadDirectoryAsync("entries", callToken);
                if (globQuery)
                {
                    await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: "entries");
                    await peer.RespondCloseAsync(token);
                }
                await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: "entries");
                var pending = await peer.ReceiveAsync(CmdQueryDirectory, token);
                AssertWindow(pending, U32(pending.Body.Span[28..]), credits: 1, Peer.MaxPayload);
                source.Cancel();
                if (!cancelShare)
                    await peer.RespondCloseAsync(token);
                await ExpectPathErrorAsync(read.WaitAsync(token), "readdir", "entries",
                    error => error is SmbContextException canceled && canceled.CancellationToken == source.Token);
                await peer.ExpectNoMessageAsync();
                await peer.RespondErrorAsync(pending, StatusNoMoreFiles, token);
            }
        }

        using (var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            var view = share.WithContext(cancellation.Token);
            var open = view.OpenAsync("remote.bin", token);
            await peer.RespondCreateAsync(token);
            var file = await open;
            var stat = file.StatAsync(token);
            var query = await peer.ReceiveAsync(CmdQueryInfo, token);
            AssertWindow(query, U32(query.Body.Span[4..]), credits: 1, Peer.MaxPayload);
            await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(new byte[96]), token);
            await stat;

            var data = new byte[Peer.MaxPayload];
            var read = file.ReadAtAsync(data, 0, token);
            var readRequest = await peer.ReceiveAsync(CmdRead, token);
            if (readRequest.Header.CreditCharge != 1 || U32(readRequest.Body.Span[4..]) != CreditAccount.PayloadPerCredit)
                throw new InvalidOperationException("The large READ did not resize to the available credit.");
            await peer.RespondReadAsync(readRequest, [12], token);
            if (await read != 1 || data[0] != 12)
                throw new InvalidOperationException("The resized READ did not return the fixture data.");

            cancellation.Cancel();
            var dispose = file.DisposeAsync().AsTask();
            await peer.RespondCloseAsync(token);
            await dispose;
            if (file.CanRead)
                throw new InvalidOperationException("Disposing the canceled share's file did not close it.");
        }

        foreach (var cancelShare in new[] { false, true })
        {
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var view = cancelShare ? share.WithContext(cancellation.Token) : share;
            var write = view.WriteFileAsync("remote.bin", new byte[] { 1 },
                cancellationToken: cancelShare ? default : cancellation.Token);
            await peer.RespondCreateAsync(token);
            await peer.RespondWriteAsync(0, [1], 0, token);
            var retry = await peer.ReceiveWriteAsync(0, [1], token);
            cancellation.Cancel();
            if (!cancelShare)
                await peer.RespondCloseAsync(token);
            await ExpectPathErrorAsync(write.WaitAsync(token), "write", "remote.bin", error => error is SmbContextException canceled &&
                canceled.CancellationToken == cancellation.Token);
            await peer.ExpectNoMessageAsync();
            await peer.RespondAsync(retry, ClientResponseWire.EncodeWrite(1, 0), token);
        }

        using (var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            Task append = share.OpenFileAsync("remote.bin", FileMode.Append, FileAccess.Write,
                cancellationToken: cancellation.Token);
            await peer.RespondCreateAsync(token);
            await peer.ReceiveAsync(CmdQueryInfo, token);
            cancellation.Cancel();
            await peer.RespondCloseAsync(token);
            await ExpectCanceledAsync(append);
        }

        using (var shareCancellation = new CancellationTokenSource())
        {
            var view = share.WithContext(shareCancellation.Token);
            var append = view.OpenFileAsync("remote.bin", FileMode.Append, FileAccess.Write,
                cancellationToken: token);
            await peer.RespondCreateAsync(token);
            await peer.ReceiveAsync(CmdQueryInfo, token);
            shareCancellation.Cancel();

            var closeReply = peer.RespondCloseAsync(token);
            var file = await append.WaitAsync(token);
            if (await file.SeekAsync(0, SeekOrigin.Current, token) != 0)
                throw new InvalidOperationException("An interrupted append size query moved the file position.");
            await file.DisposeAsync();
            await closeReply;
        }
    }

    private static async Task TestShareEnumerationAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var session = await peer.EstablishSessionAsync(token);
        var response = Convert.FromHexString(HelperTests.RpcLevelZeroResult5);
        await CheckListingAsync(response);

        // A successful transceive can carry a full RPC reply larger than the continuation READ window.
        const int nameCountOffset = 52;
        // With two extra RPC headers this produces the 4,280 / 4,280 / 108 byte
        // fragment sizes observed on Windows Server 2022 and 2025.
        const int nameUnits = 4272;
        var longName = string.Create(nameUnits - 1, 0, static (name, _) =>
        {
            for (var i = 0; i < name.Length; i++)
                name[i] = (char)('A' + i % 26);
        });
        var largeReply = new byte[response.Length + nameUnits * 2 - 4];
        response.AsSpan(0, nameCountOffset).CopyTo(largeReply);
        Put16(largeReply.AsSpan(8), (ushort)largeReply.Length);
        Put32(largeReply.AsSpan(16), (uint)(largeReply.Length - Msrpc.ResponseHeaderSize));
        Put32(largeReply.AsSpan(nameCountOffset), nameUnits);
        Put32(largeReply.AsSpan(nameCountOffset + 8), nameUnits);
        Utf16(longName, largeReply.AsSpan(nameCountOffset + 12, longName.Length * 2));
        response.AsSpan(response.Length - 12).CopyTo(largeReply.AsSpan(largeReply.Length - 12));
        await CheckListingAsync(largeReply, expectedName: longName);
        await CheckListingAsync(largeReply, overflowPrefix: 1024, fragmentBoundary: Msrpc.FragmentSize,
            expectedName: longName);
        await CheckListingAsync(largeReply[..^1], malformed: true);
        var oversizedFragmentHeader = (byte[])response.Clone();
        Put16(oversizedFragmentHeader.AsSpan(8), (ushort)largeReply.Length);
        await CheckListingAsync(oversizedFragmentHeader, malformed: true, overflowPrefix: 40);

        await CheckListingAsync(response, overflowPrefix: 40);
        await CheckListingAsync(response, overflowPrefix: 8);
        await CheckListingAsync(response, overflowPrefix: 40, fragmentBoundary: 56);
        await CheckListingAsync(response, overflowPrefix: 68, fragmentBoundary: 68);
        await CheckListingAsync(response, overflowPrefix: 40, readStatus: StatusAccessDenied);
        await CheckListingAsync(response, overflowPrefix: 40, readStatus: StatusEndOfFile);
        await CheckListingAsync(response, overflowPrefix: 8, readStatus: StatusSuccess);
        await CheckListingAsync(response, overflowPrefix: 40, emptyInitialRead: true, readStatus: StatusEndOfFile);
        await CheckListingAsync(response, overflowPrefix: 56, fragmentBoundary: 56, emptyInitialRead: true,
            readStatus: StatusEndOfFile);
        await CheckListingAsync(response, overflowPrefix: 56, fragmentBoundary: 56, emptyInitialRead: true,
            readStatus: StatusSuccess);
        await CheckListingAsync(response, overflowPrefix: 56, fragmentBoundary: 56, emptyInitialRead: true);

        await CheckListingAsync(response, overflowPrefix: 68, fragmentBoundary: 68,
            emptyInitialRead: true, closeAfterReads: 1);

        await CheckListingAsync(response, overflowPrefix: 40, fragmentBoundary: 68, closeAfterReads: 1);
        await CheckListingAsync(response, overflowPrefix: 72, fragmentBoundary: 72,
            emptyInitialRead: true, closeAfterReads: 1);

        // Same level-one reply as the Go fixture. The first fragment splits the name "docs",
        // the optional middle fragment splits the "Images" comment descriptor, and the last
        // fragment contains only the total count, null resume handle and result.
        var listing = Convert.FromHexString("05000203100000000401000000000000EC00000000000000" +
            "010000000100000000000200030000000400020003000000" +
            "08000200000000000C00020010000200000000001400020018000200000000001C000200" +
            "05000000000000000500000064006F006300730000000000" +
            "0B000000000000000B0000005400650061006D002000660069006C006500730000000000" +
            "0600000000000000060000006D0065006400690061000000" +
            "07000000000000000700000049006D00610067006500730000000000" +
            "0600000000000000060000007000720069006E0074000000" +
            "0700000000000000070000004F006600660069006300650000000000" +
            "030000000000000000000000");
        string[] expectedShares = ["docs", "media", "print"];
        await CheckListingAsync(listing, overflowPrefix: 40, fragmentBoundary: 100,
            continuationBoundaries: [248], closeAfterReads: 2, expectedNames: expectedShares);
        await CheckListingAsync(listing, overflowPrefix: 40, fragmentBoundary: 100,
            continuationBoundaries: [176, 248], closeAfterReads: 3, expectedNames: expectedShares);
        await CheckListingAsync(listing, overflowPrefix: 40, fragmentBoundary: 100,
            continuationBoundaries: [248], coalesceTrailer: true, expectedNames: expectedShares);
        await CheckListingAsync(listing[..^4], malformed: true, overflowPrefix: 40, fragmentBoundary: 100,
            continuationBoundaries: [248], coalesceTrailer: true);

        var invalidComment = (byte[])listing.Clone();
        Put32(invalidComment.AsSpan(224), 8); // The final comment declares a maximum count of seven.
        await CheckListingAsync(invalidComment, malformed: true, overflowPrefix: 40, fragmentBoundary: 100,
            continuationBoundaries: [176, 248]);

        var firstFragment = response[..48];
        Put16(firstFragment.AsSpan(8), (ushort)firstFragment.Length);
        firstFragment[3] = Msrpc.FirstFragment;
        await CheckListingAsync(firstFragment, malformed: true);

        var missingResult = response[..^4];
        await CheckListingAsync(missingResult, malformed: true);
        Put16(missingResult.AsSpan(8), (ushort)missingResult.Length);
        Put32(missingResult.AsSpan(16), (uint)(missingResult.Length - Msrpc.ResponseHeaderSize));
        await CheckListingAsync(missingResult, malformed: true);

        var wrongContext = (byte[])response.Clone();
        Put16(wrongContext.AsSpan(20), 1);
        await CheckListingAsync(wrongContext, malformed: true);

        var invalidNameOffset = (byte[])response.Clone();
        Put32(invalidNameOffset.AsSpan(56), 3); // The declared maximum name count is two.
        await CheckListingAsync(invalidNameOffset, malformed: true);

        foreach (var cancelSession in new[] { true, false })
        {
            using var cancellation = new CancellationTokenSource();
            var view = cancelSession ? session.WithContext(cancellation.Token) : session;
            var names = view.ListShareNamesAsync(cancelSession ? token : cancellation.Token);
            await RespondIpcMountAsync();
            await peer.RespondCreateAsync(token, expectedPath: "srvsvc");
            await RespondPipeAsync(11, Convert.FromHexString(HelperTests.RpcBindAck));
            await RespondPipeAsync(0, response);
            var close = await peer.ReceiveAsync(CmdClose, token);
            cancellation.Cancel();
            if (!cancelSession)
            {
                await peer.ExpectNoMessageAsync();
                await peer.RespondAsync(close, Peer.EncodeBody(new CloseResponse().Append), token);
            }
            var disconnect = await peer.ReceiveAsync(CmdTreeDisconnect, token);
            if (names.IsCompleted)
                throw new InvalidOperationException("Share enumeration returned before IPC$ was disconnected.");
            await peer.RespondAsync(disconnect, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
            if (!(await names).SequenceEqual(["A"]))
                throw new InvalidOperationException("Cancellation during pipe cleanup lost the share list.");
            if (cancelSession)
                await peer.RespondErrorAsync(close, StatusAccessDenied, token);
        }

        var logoff = session.LogoffAsync(token);
        var logoffRequest = await peer.ReceiveAsync(CmdLogoff, token);
        if (logoffRequest.Header.Status != 0 || U64(logoffRequest.Packet.Span[32..]) != 0 ||
            (logoffRequest.Header.Flags & FlagAsyncCommand) != 0)
            throw new InvalidOperationException("Ordinary LOGOFF must send zeroes in the two overlapping header fields.");
        ClientRequestWire.DecodeEmpty(CmdLogoff, logoffRequest.Body.Span);
        await peer.RespondAsync(logoffRequest, ClientResponseWire.EncodeEmpty(CmdLogoff), token);
        await logoff;

        async Task RespondIpcMountAsync()
        {
            var mount = await peer.ReceiveAsync(CmdTreeConnect, token);
            var fields = new TreeConnectRequest();
            fields.Parse(mount.Packet);
            if (Utf16(fields.Path.Span) != @"\\loopback\IPC$")
                throw new InvalidOperationException("Expected a TREE_CONNECT for IPC$.");
            await peer.RespondTreeConnectAsync(mount, token, ShareTypePipe);
        }

        async Task CheckListingAsync(byte[] reply, bool malformed = false, int overflowPrefix = 0,
            int fragmentBoundary = 0, uint? readStatus = null, string expectedName = "A", bool emptyInitialRead = false,
            int closeAfterReads = 0, int[]? continuationBoundaries = null, string[]? expectedNames = null,
            bool coalesceTrailer = false)
        {
            var names = session.ListShareNamesAsync(token);
            await RespondIpcMountAsync();
            await peer.RespondCreateAsync(token, expectedPath: "srvsvc");
            var bindCallId = await RespondPipeAsync(11, Convert.FromHexString(HelperTests.RpcBindAck));
            var enumCallId = await RespondPipeAsync(0, reply, overflowPrefix, fragmentBoundary, readStatus, emptyInitialRead,
                closeAfterReads, continuationBoundaries, coalesceTrailer);
            if (enumCallId != unchecked(bindCallId + 1))
                throw new InvalidOperationException("Expected consecutive RPC call IDs.");
            var close = await peer.ReceiveAsync(CmdClose, token);
            if (names.IsCompleted)
                throw new InvalidOperationException("Share enumeration must await CLOSE on the pipe.");
            await peer.RespondCloseAsync(close, token);
            var disconnect = await peer.ReceiveDisconnectAsync(token);
            if (close.Header.SessionId != disconnect.Header.SessionId || close.Header.TreeId != disconnect.Header.TreeId ||
                names.IsCompleted)
                throw new InvalidOperationException("Share enumeration must await TREE_DISCONNECT after closing the pipe.");
            await peer.RespondAsync(disconnect, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
            if (readStatus == StatusAccessDenied)
                await ExpectPathErrorAsync(names, "listSharenames", "srvsvc",
                    error => error is UnauthorizedAccessException { InnerException: SmbResponseException { Status: StatusAccessDenied } });
            else if (readStatus == StatusEndOfFile)
                await ExpectPathErrorAsync(names, "listSharenames", "srvsvc",
                    error => error is SmbResponseException { Status: StatusEndOfFile, InnerException: null });
            else if (malformed || readStatus == StatusSuccess)
                await ExpectPathErrorAsync(names, "listSharenames", "srvsvc",
                    error => error is SmbInvalidResponseException
                    { Message: "invalid response error: broken net share enum response format" });
            else if (!(await names).SequenceEqual(expectedNames ?? [expectedName]))
                throw new InvalidOperationException("Expected the pinned client's share list.");
        }

        async Task<uint> RespondPipeAsync(byte type, byte[] reply, int overflowPrefix = 0,
            int fragmentBoundary = 0, uint? readStatus = null, bool emptyInitialRead = false, int closeAfterReads = 0,
            int[]? continuationBoundaries = null, bool coalesceTrailer = false)
        {
            var message = await peer.ReceiveAsync(CmdIoctl, token);
            var request = ClientRequestWire.DecodeIoctl(message.Body);
            if (request.ControlCode != FSCTLPipeTransceive || request.Input.Span[2] != type ||
                request.MaxOutputResponse != (type == 11 ? Msrpc.FragmentSize : 1024) ||
                (type == 0 && U16(request.Input.Span[22..]) != 15))
                throw new InvalidOperationException($"Expected an RPC PDU of type {type}.");
            var callId = U32(request.Input.Span[12..]);
            Put32(reply.AsSpan(12), callId);
            var continuations = new Queue<byte[]>();
            if (fragmentBoundary != 0)
            {
                var position = fragmentBoundary;
                var boundaryIndex = 0;
                while (position < reply.Length)
                {
                    var remaining = reply.Length - position;
                    var count = continuationBoundaries is not null && boundaryIndex < continuationBoundaries.Length
                        ? continuationBoundaries[boundaryIndex++] - position
                        : Math.Min(remaining, Msrpc.FragmentSize - Msrpc.ResponseHeaderSize);
                    byte[] fragment = [.. reply[..Msrpc.ResponseHeaderSize], .. reply.AsSpan(position, count)];
                    fragment[3] = count == remaining ? Msrpc.LastFragment : (byte)0;
                    Put16(fragment.AsSpan(8), (ushort)fragment.Length);
                    Put32(fragment.AsSpan(16), (uint)remaining);
                    continuations.Enqueue(fragment);
                    position += count;
                }
                reply = reply[..fragmentBoundary];
                reply[3] = Msrpc.FirstFragment;
                Put16(reply.AsSpan(8), (ushort)fragmentBoundary);
            }
            if (coalesceTrailer)
            {
                var records = continuations.Dequeue();
                var trailer = continuations.Dequeue();
                continuations.Enqueue([.. records, .. trailer]);
            }
            var output = overflowPrefix == 0 ? reply : reply[..overflowPrefix];
            await peer.RespondAsync(message,
                ClientResponseWire.EncodeIoctl(request.ControlCode, request.FileId, 0, null, output),
                token, status: overflowPrefix == 0 ? StatusSuccess : ClientWire.BufferOverflow);
            if (overflowPrefix != 0)
            {
                var reads = 0;
                var read = await peer.ReceiveReadAsync(0, (uint)(Msrpc.FragmentSize - overflowPrefix), token);
                if (emptyInitialRead)
                {
                    await peer.RespondReadAsync(read, [], token);
                    if (++reads == closeAfterReads)
                        return callId;
                    read = await peer.ReceiveReadAsync(0, Msrpc.FragmentSize, token);
                }
                if (readStatus is uint status)
                {
                    if (status == StatusSuccess)
                        await peer.RespondReadAsync(read, [], token);
                    else
                        await peer.RespondErrorAsync(read, status, token);
                    return callId;
                }
                if (overflowPrefix < reply.Length)
                {
                    await peer.RespondReadAsync(read, reply[overflowPrefix..], token);
                }
                else
                {
                    await peer.RespondReadAsync(read, continuations.Dequeue(), token);
                }
                if (++reads == closeAfterReads)
                    return callId;
                foreach (var fragment in continuations)
                {
                    read = await peer.ReceiveReadAsync(0, Msrpc.FragmentSize, token);
                    await peer.RespondReadAsync(read, fragment, token);
                    if (++reads == closeAfterReads)
                        return callId;
                }
            }
            return callId;
        }
    }

    private static async Task TestGrantedTransactWindowAsync(CancellationToken token, bool useNegotiatedFileOutputSizes)
    {
        const uint bytesPerCredit = CreditAccount.PayloadPerCredit;
        await using var peer = await Peer.CreateAsync(token, maxCredits: 16, useNegotiatedFileOutputSizes);
        var share = await peer.MountAsync(token);

        var link = share.ReadLinkAsync("link", token);
        await peer.RespondCreateAsync(token, creditGrant: 2, expectedPath: "link");
        var ioctl = await peer.ReceiveAsync(CmdIoctl, token);
        var request = ClientRequestWire.DecodeIoctl(ioctl.Body);
        // Four handshake credits plus one from TREE_CONNECT and a net gain of one from CREATE.
        AssertWindow(ioctl, request.MaxOutputResponse, credits: 6, ExpectedOutput(6));
        if (request.ControlCode != ClientFileWire.GetReparsePoint || !request.Input.IsEmpty)
            throw new InvalidOperationException("Expected a GET_REPARSE_POINT request without input data.");
        var reparse = ClientFileWire.EncodeSymlink("target", "target", relative: true);
        await peer.RespondAsync(ioctl,
            ClientResponseWire.EncodeIoctl(request.ControlCode, request.FileId, 0, null, reparse), token);
        await peer.RespondCloseAsync(token);
        if (await link != "target")
            throw new InvalidOperationException("Reading the link lost its target when the output window shrank.");

        var open = share.OpenAsync("directory", token);
        await peer.RespondCreateAsync(token, creditGrant: 2, attributes: FileAttributes.Directory);
        var directory = await open;
        var stat = directory.StatAsync(token);
        var query = await peer.ReceiveAsync(CmdQueryInfo, token);
        AssertWindow(query, U32(query.Body.Span[4..]), credits: 3, ExpectedOutput(3));
        await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(new byte[96]), token, creditGrant: 2);
        await stat;

        var names = directory.ReadDirectoryNamesAsync(0, token);
        query = await peer.ReceiveAsync(CmdQueryDirectory, token);
        AssertWindow(query, U32(query.Body.Span[28..]), credits: 2, ExpectedOutput(2));
        var page = new ArrayBufferWriter<byte>();
        FileSystemInformation.AppendFileDirInfo(page, new Smb.Wire.FileInfo { Name = "entry" });
        await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(page.WrittenMemory), token);
        query = await peer.ReceiveAsync(CmdQueryDirectory, token);
        AssertWindow(query, U32(query.Body.Span[28..]), credits: 1, ExpectedOutput(1));
        await peer.RespondErrorAsync(query, StatusNoMoreFiles, token, creditGrant: 0);
        if (!(await names).SequenceEqual(["entry"]))
            throw new InvalidOperationException("Changing the window between pages lost a directory entry.");
        var close = directory.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;

        var destination = new string('x', (int)bytesPerCredit / 2 - 1);
        var rename = share.RenameAsync("old", destination, token);
        await peer.RespondCreateAsync(token, creditGrant: 0, expectedPath: "old");
        // The next request must be cleanup. An indivisible SET_INFO cannot spend a credit the peer never granted.
        await peer.RespondCloseAsync(token);
        try
        {
            await rename;
        }
        catch (SmbLinkException error) when (error.Operation == "rename" && error.OldPath == "old" &&
            error.NewPath == destination && error.InnerException is SmbInternalException)
        {
            return;
        }
        throw new InvalidOperationException("Expected a local error for a SET_INFO input larger than the granted window.");

        uint ExpectedOutput(uint credits) => useNegotiatedFileOutputSizes ? Peer.MaxPayload : credits * bytesPerCredit;
    }

    private static async Task TestNegotiatedFileOutputBufferBoundsAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        const string path = "file";
        var open = share.OpenAsync(path, token);
        await peer.RespondCreateAsync(token, expectedPath: path);
        var file = await open;

        var stat = file.StatAsync(token);
        var query = await peer.ReceiveAsync(CmdQueryInfo, token);
        AssertWindow(query, U32(query.Body.Span[4..]), credits: 1, Peer.MaxPayload);
        var truncated = ClientResponseWire.EncodeInfo(new byte[96]);
        Put32(truncated.Body()[4..], Peer.MaxPayload);
        await peer.RespondAsync(query, truncated, token);
        await ExpectPathErrorAsync(stat, "stat", path, error => error is SmbInvalidResponseException);

        var buffer = new byte[CreditAccount.PayloadPerCredit + 1];
        buffer.AsSpan().Fill(0xCC);
        var read = file.ReadAtAsync(buffer, 0, token).AsTask();
        var request = await peer.ReceiveReadAsync(0, CreditAccount.PayloadPerCredit, token);
        await peer.RespondReadAsync(request, new byte[buffer.Length], token);
        await ExpectPathErrorAsync(read, "read", path, error => error is SmbInvalidResponseException);
        if (buffer.AsSpan().ContainsAnyExcept((byte)0xCC))
            throw new InvalidOperationException("An oversized READ reply modified the caller's buffer.");

        var close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;
    }

    private static async Task TestWriteFileRetriesAsync(CancellationToken token)
    {
        const string path = @"folder\file";
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token, ioLimit: 2);
        var data = "abcd"u8.ToArray();

        foreach (var (writeStatus, closeStatus) in new[]
        {
            (StatusSuccess, StatusSuccess), (StatusSuccess, StatusAccessDenied), (DiskFull, StatusAccessDenied),
        })
        {
            var write = share.WriteFileAsync("./folder/file", data, cancellationToken: token);
            var create = await peer.ReceiveAsync(CmdCreate, token);
            var fields = ClientRequestWire.DecodeCreate(create.Body);
            if (fields.Name != path || fields.CreateDisposition != FileOverwriteIf)
                throw new InvalidOperationException("Expected a CREATE that creates or truncates the destination.");
            await peer.RespondCreateAsync(create, token);

            await peer.RespondWriteAsync(0, "ab"u8.ToArray(), 0, token);
            await peer.RespondWriteAsync(0, "ab"u8.ToArray(), 1, token);
            await peer.RespondWriteAsync(1, "bc"u8.ToArray(), 1, token);
            var last = await peer.ReceiveWriteAsync(2, "cd"u8.ToArray(), token);
            if (writeStatus == StatusSuccess)
                await peer.RespondAsync(last, ClientResponseWire.EncodeWrite(2, 0), token);
            else
                await peer.RespondErrorAsync(last, writeStatus, token);
            await peer.RespondCloseAsync(token, closeStatus);

            if (writeStatus != StatusSuccess)
                await ExpectPathErrorAsync(write, "write", path, error => error is SmbResponseException { Status: DiskFull });
            else if (closeStatus != StatusSuccess)
                await ExpectPathErrorAsync(write, "close", path, error => error is UnauthorizedAccessException
                    { InnerException: SmbResponseException { Status: StatusAccessDenied } });
            else
                await write;
        }

        await peer.ExpectNoMessageAsync();
    }

    private static async Task TestTransportEofAsync(CancellationToken token)
    {
        const string path = "remote.bin";
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        var open = share.OpenAsync(path, token);
        await peer.RespondCreateAsync(token);
        var file = await open;
        var data = new byte[3];

        var read = file.ReadAsync(data, token).AsTask();
        await peer.RespondReadAsync(await peer.ReceiveReadAsync(0, 3, token), [1, 2], token);
        if (await read != 2 || file.Position != 2 || !data.AsSpan().SequenceEqual(new byte[] { 1, 2, 0 }))
            throw new InvalidOperationException("A short read returned the wrong bytes or file position.");

        read = file.ReadAsync(data, token).AsTask();
        await peer.RespondErrorAsync(await peer.ReceiveReadAsync(2, 3, token), StatusEndOfFile, token);
        if (await read != 0 || file.Position != 2)
            throw new InvalidOperationException("An SMB end-of-file status must return zero and preserve position.");

        read = file.ReadAsync(data, token).AsTask();
        await peer.ReceiveReadAsync(2, 3, token);
        await peer.CloseTransportAsync();
        await ExpectPathErrorAsync(read, "read", path, IsCleanTransportEof);
        await ExpectPathErrorAsync(share.OpenAsync(path, token), "open", path, IsCleanTransportEof);
        if (file.Position != 2)
            throw new InvalidOperationException("A disconnect must leave the sequential read position unchanged.");

        static bool IsCleanTransportEof(Exception? error) => error is SmbTransportException
            { Message: "connection error: EOF", InnerException: EndOfStreamException };
    }

    private static async Task TestCanceledSequentialIoAsync(CancellationToken token)
    {
        const string path = "remote.bin";
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        using var context = new CancellationTokenSource();
        var open = share.WithContext(context.Token).CreateAsync(path);
        await peer.RespondCreateAsync(token);
        var file = await open;
        file.Position = 5;
        context.Cancel();

        if (await file.ReadAsync(Memory<byte>.Empty) != 0 || await file.WriteStringAsync("") != 0 ||
            await file.SeekAsync(0, SeekOrigin.Current) != 5)
            throw new InvalidOperationException("Empty I/O should complete locally at the current position.");

        byte[] buffer = [42];
        await ExpectPathErrorAsync(file.ReadAsync(buffer).AsTask(), "read", path, IsShareCancellation);
        if (await file.SeekAsync(0, SeekOrigin.Current) != 5 || buffer[0] != 42)
            throw new InvalidOperationException("A canceled READ changed the buffer or position.");
        await ExpectPathErrorAsync(file.WriteStringAsync("a"), "write", path, IsShareCancellation);
        if (await file.SeekAsync(0, SeekOrigin.Current) != 4)
            throw new InvalidOperationException("A canceled sequential WRITE must move the position back by one byte.");

        using var perCall = new CancellationTokenSource();
        perCall.Cancel();
        await ExpectPathErrorAsync(file.WriteStringAsync("", perCall.Token), "write", path,
            error => error is SmbContextException contextError && contextError.CancellationToken == perCall.Token);
        if (await file.SeekAsync(0, SeekOrigin.Current) != 4)
            throw new InvalidOperationException("A per-call cancellation changed the position before taking the lock.");
        await peer.ExpectNoMessageAsync();

        var dispose = file.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(token);
        await dispose;

        bool IsShareCancellation(Exception? error) => error is SmbContextException contextError &&
            contextError.Message == "context canceled" && !contextError.IsTimeout && contextError.CancellationToken == context.Token;
    }

    private static async Task ExpectPathErrorAsync(Task task, string operation, string path, Func<Exception?, bool> cause)
    {
        try
        {
            await task;
        }
        catch (SmbPathException error) when (error.Operation == operation && error.Path == path && cause(error.InnerException))
        {
            return;
        }
        throw new InvalidOperationException($"Expected a {operation} path error for {path}.");
    }

    private static void AssertWindow(Message message, uint window, ushort credits, uint expectedWindow)
    {
        if (message.Header.CreditCharge != credits || window != expectedWindow)
            throw new InvalidOperationException($"Expected command {message.Header.Command} with {credits} credits " +
                $"and a {expectedWindow}-byte output window, received {message.Header.CreditCharge} credits and {window} bytes.");
    }

    private static async Task ExpectCanceledAsync(Task task)
    {
        try
        {
            await task;
        }
        catch (SmbContextException)
        {
            return;
        }
        catch (SmbPathException error) when (SmbShare.CausedBy<SmbContextException>(error))
        {
            return;
        }
        throw new InvalidOperationException("Expected the operation to be canceled.");
    }

    private static Task<ClientResponse> ReadAsync(ClientConnection connection, Memory<byte> buffer,
        CancellationToken token)
    {
        var packet = Request(49, 49);
        Put32(packet.Body()[4..], (uint)buffer.Length);
        return connection.ExchangeAsync(CmdRead, packet, token, readBuffer: buffer).AsTask();
    }

    private readonly record struct Message
    {
        public Header Header { get; init; }
        public ReadOnlyMemory<byte> Packet { get; init; }

        internal ReadOnlyMemory<byte> Body => Packet[HeaderSize..];

        public Message(Header header, ReadOnlyMemory<byte> packet)
        {
            Header = header;
            Packet = packet;
        }
    }

    private sealed class Peer : IAsyncDisposable
    {
        internal const uint MaxPayload = 1024 * 1024;
        private const ulong SessionId = 13;
        private const uint TreeId = 17;
        internal static readonly WireId FileId = new WireId([1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);

        private readonly DirectTcpConnection _server;
        private SmbSigner? _clientSignatureVerifier;

        internal ClientConnection Client { get; }

        public Peer(ClientConnection client, DirectTcpConnection server)
        {
            _server = server;
            Client = client;
        }

        public async ValueTask DisposeAsync()
        {
            _clientSignatureVerifier?.Dispose();
            await Client.DisposeAsync();
            await _server.DisposeAsync();
        }

        internal static async Task<Peer> CreateAsync(CancellationToken token, ushort maxCredits = 1,
            bool useNegotiatedFileOutputSizes = true)
        {
            var (socket, server) = await OpenPairAsync(token);
            var transport = new DirectTcpConnection(socket, DirectTcpRole.Client);
            return new Peer(new ClientConnection(transport, maxCredits, useNegotiatedFileOutputSizes: useNegotiatedFileOutputSizes), server);
        }

        internal static async Task<(Socket Socket, DirectTcpConnection Server)> OpenPairAsync(CancellationToken token)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(listener.LocalEndpoint, token);
                var peer = await listener.AcceptSocketAsync(token);
                peer.NoDelay = true;
                return (socket, new DirectTcpConnection(peer, DirectTcpRole.Server));
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        internal async Task<SmbSession> EstablishSessionAsync(CancellationToken token, uint ioLimit = MaxPayload,
            uint? writeLimit = null, bool verifyClientSignatures = false)
        {
            using var initiator = new NtlmInitiator("local", "synthetic", "FIXTURE");
            var handshake = Client.EstablishAsync(new Negotiator { SpecifiedDialect = SmbDialect.Smb210 }, initiator, token);
            var completed = await CompleteHandshakeAsync(_server, token, ioLimit, writeLimit);
            await handshake;
            if (verifyClientSignatures)
                _clientSignatureVerifier = new SmbSigner(completed.SessionKey ?? throw new InvalidOperationException("Missing NTLM session key."),
                    SmbSigningAlgorithm.HmacSha256);

            return new SmbSession(Client, "loopback", default);
        }

        internal static async Task<AcceptResult> CompleteHandshakeAsync(DirectTcpConnection server, CancellationToken token,
            uint ioLimit = MaxPayload, uint? writeLimit = null, uint capabilities = CapLargeMTU)
        {
            var credentials = new MemoryCredentials();
            credentials.Add("FIXTURE", "local", "synthetic");
            var acceptor = new NtlmServer(credentials, "FIXTURE");
            var negotiate = await ReceiveAsync(server, CmdNegotiate, token);
            var parameters = ClientResponseWire.EncodeNegotiate(
                new ClientNegotiateResponse(SigningEnabled, DialectSMB21, 0, default, capabilities,
                    MaxPayload, ioLimit, writeLimit ?? ioLimit, default, default, 0, 0, 0, default, default), null);
            await RespondAsync(server, negotiate, parameters, token);

            var setup = await ReceiveAsync(server, CmdSessionSetup, token);
            var challenge = await acceptor.AcceptAsync(ClientRequestWire.DecodeSessionSetup(setup.Body).SecurityBuffer, token);
            await RespondAsync(server, setup, ClientResponseWire.EncodeSessionSetup(0, challenge.OutputToken), token,
                status: StatusMoreProcessingRequired, sessionId: SessionId);

            setup = await ReceiveAsync(server, CmdSessionSetup, token);
            var completed = await acceptor.AcceptAsync(ClientRequestWire.DecodeSessionSetup(setup.Body).SecurityBuffer, token);
            await RespondAsync(server, setup, ClientResponseWire.EncodeSessionSetup(0, completed.OutputToken), token,
                sessionId: SessionId);
            return completed;
        }

        internal async Task<SmbShare> MountAsync(CancellationToken token, uint ioLimit = MaxPayload, uint? writeLimit = null,
            bool verifyClientSignatures = false)
        {
            var session = await EstablishSessionAsync(token, ioLimit, writeLimit, verifyClientSignatures);
            return await CompleteMountAsync(session.MountAsync("fixture", token), token);
        }

        internal async Task<SmbShare> CompleteMountAsync(Task<SmbShare> mounted, CancellationToken token)
        {
            var tree = await ReceiveAsync(CmdTreeConnect, token);
            await RespondTreeConnectAsync(tree, token);
            return await mounted;
        }

        internal Task RespondTreeConnectAsync(Message tree, CancellationToken token, byte shareType = ShareTypeDisk)
        {
            var treeResponse = new TreeConnectResponse { ShareType = shareType };
            return RespondAsync(tree, EncodeBody(treeResponse.Append), token, treeId: TreeId);
        }

        internal async Task<Message> ReceiveAsync(ushort command, CancellationToken token)
        {
            var message = await ReceiveAsync(_server, command, token);
            if (_clientSignatureVerifier is { } verifier &&
                ((message.Header.Flags & FlagSigned) == 0 || !verifier.Verify(message.Packet.ToArray())))
                throw new InvalidOperationException($"Invalid signature for client command {command}.");
            return message;
        }

        internal static async Task<Message> ReceiveAsync(DirectTcpConnection server, ushort command, CancellationToken token)
        {
            using var frame = await server.ReadMessageAsync(token) ?? throw new EndOfStreamException();
            var packet = frame.Payload.ToArray();
            var header = new Header();
            header.Parse(packet);
            if (header.Command != command)
                throw new InvalidOperationException($"Expected command {command}, received {header.Command}.");
            return new Message(header, packet);
        }

        internal async Task<Message> ReceiveDisconnectAsync(CancellationToken token)
        {
            var request = await ReceiveAsync(CmdTreeDisconnect, token);
            if (request.Header.SessionId != SessionId || request.Header.TreeId != TreeId ||
                request.Header.CreditCharge != 1 || request.Body.Span is not [4, 0, 0, 0])
                throw new InvalidOperationException("Expected TREE_DISCONNECT for the mounted tree and session.");
            return request;
        }

        internal async Task ExpectNoMessageAsync()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
            try
            {
                using var packet = await _server.ReadMessageAsync(timeout.Token);
                throw new InvalidOperationException("A new request used an extra credit.");
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested)
            {
            }
        }

        internal async Task RespondCreateAsync(CancellationToken token, ulong size = 3, ushort creditGrant = 1,
            ReadOnlyMemory<byte> timestamps = default, FileAttributes attributes = default, string? expectedPath = null)
        {
            var request = await ReceiveAsync(CmdCreate, token);
            if (expectedPath is not null && ClientRequestWire.DecodeCreate(request.Body).Name != expectedPath)
                throw new InvalidOperationException($"Expected a CREATE for {expectedPath}.");
            await RespondCreateAsync(request, token, size, creditGrant, timestamps, attributes);
        }

        internal async Task RespondCreateAsync(Message request, CancellationToken token, ulong size = 3,
            ushort creditGrant = 1, ReadOnlyMemory<byte> timestamps = default, FileAttributes attributes = default)
        {
            var response = new CreateResponse { FileId = FileId, EndOfFile = size, FileAttributes = (uint)attributes };
            var packet = EncodeBody(response.Append);
            timestamps.Span.CopyTo(packet.Body()[8..40]);
            await RespondAsync(request, packet, token, creditGrant: creditGrant);
        }

        internal async Task RespondCloseAsync(CancellationToken token, uint status = StatusSuccess) =>
            await RespondCloseAsync(await ReceiveAsync(CmdClose, token), token, status);

        internal async Task RespondCloseAsync(Message request, CancellationToken token, uint status = StatusSuccess)
        {
            var fields = new CloseRequest();
            fields.Parse(request.Packet);
            if (!fields.FileId.Equals(FileId))
                throw new InvalidOperationException("The client closed a different handle.");
            if (status != StatusSuccess)
            {
                await RespondErrorAsync(request, status, token);
                return;
            }
            var response = new CloseResponse();
            await RespondAsync(request, EncodeBody(response.Append), token);
        }

        internal async Task<Message> ReceiveReadAsync(ulong offset, uint length, CancellationToken token, WireId? fileId = null)
        {
            var request = await ReceiveAsync(CmdRead, token);
            var fields = ClientRequestWire.DecodeRead(request.Body.Span);
            var expectedId = fileId ?? FileId;
            var actualId = fields.FileId;
            if (fields.Offset != offset || fields.Length != length || fields.MinimumCount != 1 || !actualId.Equals(expectedId))
                throw new InvalidOperationException($"Expected READ length {length} at offset {offset} with minimum count 1, " +
                    $"received length {fields.Length} at offset {fields.Offset} with minimum count {fields.MinimumCount}. " +
                    $"Expected file ID {Convert.ToHexString(expectedId)}, received {Convert.ToHexString(actualId)}.");
            return request;
        }

        internal async Task<Message> ReceiveWriteAsync(ulong offset, byte[] data, CancellationToken token, WireId? fileId = null)
        {
            var request = await ReceiveAsync(CmdWrite, token);
            var fields = ClientRequestWire.DecodeWrite(request.Body);
            if (fields.Offset != offset || !fields.FileId.Equals(fileId ?? FileId) || !fields.Data.Span.SequenceEqual(data))
                throw new InvalidOperationException($"Expected WRITE of {Convert.ToHexString(data)} at offset {offset}.");
            return request;
        }

        internal async Task RespondWriteAsync(ulong offset, byte[] data, uint count, CancellationToken token)
        {
            var request = await ReceiveWriteAsync(offset, data, token);
            await RespondAsync(request, ClientResponseWire.EncodeWrite(count, 0), token);
        }

        internal Task RespondReadAsync(Message request, byte[] data, CancellationToken token, ulong asyncId = 0,
            ushort creditGrant = 1) =>
            RespondAsync(request, EncodeBody(writer => WireResponses.ReadResponseAppend(writer, data)), token,
                asyncId: asyncId, creditGrant: creditGrant);

        internal Task RespondErrorAsync(Message request, uint status, CancellationToken token, ushort creditGrant = 1) =>
            RespondAsync(request, ClientErrorWire.EncodeError(null), token, status, creditGrant: creditGrant);

        internal ValueTask CloseTransportAsync() => _server.DisposeAsync();

        internal async Task EndAfterFramePrefixAsync(byte[] prefix, CancellationToken token)
        {
            await _server.UnderlyingStream!.WriteAsync(prefix, token);
            await CloseTransportAsync();
        }

        internal Task RespondAsync(Message request, byte[] packet, CancellationToken token, uint status = 0,
            ulong? sessionId = null, uint? treeId = null, ulong asyncId = 0, ushort creditGrant = 1) =>
            RespondAsync(_server, request, packet, token, status, sessionId, treeId, asyncId, creditGrant);

        internal static async Task RespondAsync(DirectTcpConnection server, Message request, byte[] packet,
            CancellationToken token, uint status = 0, ulong? sessionId = null, uint? treeId = null, ulong asyncId = 0,
            ushort creditGrant = 1) =>
            await server.WriteMessageAsync(EncodeResponse(request, packet, status, sessionId, treeId, asyncId, creditGrant), token);

        internal static byte[] EncodeResponse(Message request, byte[] packet, uint status = 0, ulong? sessionId = null,
            uint? treeId = null, ulong asyncId = 0, ushort creditGrant = 1)
        {
            var response = Header.Create(request.Header.Command);
            response.Flags = FlagServerToRedir | (asyncId == 0 ? 0 : FlagAsyncCommand);
            response.Status = status;
            response.MessageId = request.Header.MessageId;
            response.Credit = creditGrant;
            response.SessionId = sessionId ?? request.Header.SessionId;
            response.TreeId = treeId ?? request.Header.TreeId;
            response.AsyncId = asyncId;
            response.EncodeAt(packet);
            return packet;
        }

        internal static byte[] EncodeBody(Action<ArrayBufferWriter<byte>> append)
        {
            var writer = new ArrayBufferWriter<byte>();
            Header.Create(0).Append(writer);
            append(writer);
            return writer.WrittenSpan.ToArray();
        }
    }
}
