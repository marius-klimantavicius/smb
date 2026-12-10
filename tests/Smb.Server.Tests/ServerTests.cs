using System.ComponentModel;
using System.Net;
using Smb.Authentication;
using Smb.Cryptography;
using Smb.Host;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;
using FileInfo = Smb.Server.Vfs.FileInfo;

public sealed class ServerTests
{
    public static bool HasPartialPacFixture => Environment.GetEnvironmentVariable("KERBEROS_TEST_EXPECT_PARTIAL_PAC") == "1";

    public static bool HasKerberosServiceFixture => Environment.GetEnvironmentVariable("KERBEROS_TEST_KDC") is not null && Environment.GetEnvironmentVariable("KERBEROS_TEST_SERVICE_KEYTAB") is not null;

    [Fact(DisplayName = "Directory codec in caller-owned buffers", Timeout = 12000)]
    public static void DirectoryCodecInCallerOwnedBuffers() => CodecBufferTests.Run();

    [Fact(DisplayName = "TCP listen addresses and listener restart", Timeout = 12000)]
    public static Task ListenAddressesCases() => ListenAddresses.RunAsync();

    [Fact(DisplayName = "SMB 3.1.1 session transcripts and authenticated transforms", Timeout = 12000)]
    public static Task SessionProtectionCases() => SessionProtection.RunAsync();

    [Fact(DisplayName = "Multi-protocol negotiation and signed Windows-style file operations", Timeout = 12000)]
    public static Task MultiProtocolFilesCases() => MultiProtocolFiles.RunAsync();

    [Fact(DisplayName = "Default and explicit logging, output streams and source levels", Timeout = 12000)]
    public static Task LoggingCases() => Logging.RunAsync();

    [Fact(DisplayName = "NTLMv2 exclusive directory CREATE, paging, restart and output limits", Timeout = 12000)]
    public static Task DirectoryQueriesCases() => DirectoryQueries.RunAsync();

    [Fact(DisplayName = "Successful NTLMv2 file compounds with and without required signing", Timeout = 12000)]
    public static Task CompoundFilesCases() => CompoundFiles.RunAsync();

    [Fact(DisplayName = "SET_INFO timestamp callbacks and disk through Direct TCP", Timeout = 12000)]
    public static Task SetInfoTimestampsCases() => SetInfoTimestamps.RunAsync();

    [Fact(DisplayName = "Standalone NTLMv2 file and filesystem information", Timeout = 12000)]
    public static Task StandaloneInformationCases() => StandaloneInformation.RunAsync();

    [Fact(DisplayName = "Read results and edited metadata from a local backend wrapper", Timeout = 12000)]
    public static Task BackendContractCases() => BackendContract.RunAsync();

    [Fact(DisplayName = "CREATE Stat failure, callback context and handle cleanup", Timeout = 12000)]
    public static Task CREATEStatFailureCallbackContextAndHandleCleanup() => BackendContract.CreateStatFailureAsync();

    [Fact(DisplayName = "Byte-range locks and uncached opens with server-required signing", Timeout = 12000)]
    public static Task ByteRangeLocksAndUncachedOpensWithServerRequiredSigning() => Locks(serverRequiresSigning: true);

    [Fact(DisplayName = "Byte-range locks and uncached opens with client-required signing", Timeout = 12000)]
    public static Task ByteRangeLocksAndUncachedOpensWithClientRequiredSigning() => Locks(serverRequiresSigning: false);

    [Fact(DisplayName = "Signed byte-range locks across client connections and trees", Timeout = 12000)]
    public static Task SharedByteRangesCases() => SharedByteRanges.RunAsync();

    [Fact(DisplayName = "Change notification batches, filters and output cutoffs", Timeout = 12000)]
    public static Task ChangeNotifyBatchesCases() => ChangeNotifyBatches.RunAsync();

    [Fact(DisplayName = "NTLMv2 directory changes, completion filters and optional signing", Timeout = 12000)]
    public static Task LocalChangeNotificationsCases() => LocalChangeNotifications.RunAsync();

    [Fact(DisplayName = "Signed SMB 3.0 and 3.0.2 filesystem controls", Timeout = 12000)]
    public static Task SignedFileSystemControlsCases() => SignedFileSystemControls.RunAsync();

    [Fact(Skip = "Requires the live Kerberos service fixture", SkipUnless = nameof(HasKerberosServiceFixture))]
    [Trait("Category", "Integration")]
    public static Task MutualAuthentication() => KerberosAdapterTests.VerifyMutualAuthenticationAsync();

    [Fact(Skip = "Requires the partial PAC fixture", SkipUnless = nameof(HasPartialPacFixture))]
    [Trait("Category", "Integration")]
    public static Task PartialPacPolicy() => KerberosAdapterTests.VerifyPartialPacPolicyAsync();

    [Fact(DisplayName = "Configured dialect and initial credit grant", Timeout = 12000)]
    public static async Task NegotiationLimits()
    {
        ushort[] offers = [DialectSMB311, DialectSMB21, DialectSMB302, DialectSMB202, DialectSMB30];
        (ushort Ceiling, uint Credits, ushort Request, ushort? Selected, ushort Grant)[] cases =
        [
            (DialectSMB202, 0, 0, DialectSMB202, 0),
            (DialectSMB302, 0, 33, DialectSMB302, 0),
            (DialectSMB202, 1, 0, DialectSMB202, 1),
            (DialectSMB21, 24, 33, DialectSMB21, 24),
            (DialectSMB30, 8192, 4096, DialectSMB30, 4096),
            (DialectSMB302, 65535, 65535, DialectSMB302, 65535),
            (0x0303, 65536, 65535, DialectSMB302, 65535),
            (DialectSMB311, 65537, 65535, DialectSMB311, 65535),
            (ushort.MaxValue, uint.MaxValue, 65535, DialectSMB311, 65535),
            (0x0201, 1, 0, null, 1),
        ];
        foreach (var test in cases)
        {
            await using var server = new SmbServer(new SmbServerOptions
            {
                EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                Shares = [new DiskShare("share", new PipeBackend())],
                Authentication = GuestAuthentication.CreateFactory(),
                MaximumDialect = test.Ceiling,
                MaximumCredits = test.Credits,
            });
            using var stop = new CancellationTokenSource();
            var serving = server.ListenAndServeAsync(stop.Token);

            try
            {
                await using var peer = await Peer.ConnectAsync(server);
                var negotiate = peer.Build(CmdNegotiate, Peer.NegotiateBody(offers, SigningEnabled, default, 0));
                WriteUInt16LittleEndian(negotiate.AsSpan(14), test.Request);
                await peer.WritePacketAsync(negotiate);

                var reply = await peer.ReceiveAsync();
                Check(reply.Header.Command == CmdNegotiate && reply.Header.Status == (test.Selected.HasValue ? StatusSuccess : StatusNotSupported));
                Check(reply.Header.Credit == test.Grant);
                if (test.Selected is ushort selected)
                    Check(ReadUInt16LittleEndian(reply.Body[4..]) == selected);
            }
            finally
            {
                await stop.CancelAsync();
                await serving;
            }
        }
    }

    [Fact(DisplayName = "Authentication continuation, signing and session isolation", Timeout = 12000)]
    public static async Task Authentication()
    {
        using var scratch = new Scratch();
        byte[] key = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

        var exchanges = 0;
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
            Authentication = () => { Interlocked.Increment(ref exchanges); return new TwoStepAuthentication(key); },
            RequireSigning = true,
            MaximumCredits = 24,
        });
        _ = server.ListenAndServeAsync();

        try
        {
            await using var client = await Peer.ConnectAsync(server);
            var first = await client.NegotiateAsync(DialectSMB202, DialectSMB302, DialectSMB311);
            Check(ReadUInt16LittleEndian(first.Body[4..]) == DialectSMB302 && first.Header.Credit == 1);
            Check(ReadUInt16LittleEndian(first.Body[2..]) == (SigningEnabled | SigningRequired));
            Check(ReadUInt32LittleEndian(first.Body[28..]) == 65_536);
            Check(ReadUInt32LittleEndian(first.Body[32..]) == 1u << 20);
            Check(ReadUInt32LittleEndian(first.Body[36..]) == 1u << 20);
            await client.TreeConnectAsync("share", StatusUserSessionDeleted);

            var challenge = await client.SetupAsync([1], StatusMoreProcessingRequired);
            Check(challenge.Header.SessionId != 0 && challenge.Body[8..].SequenceEqual(new byte[] { 2 }));
            await client.TreeConnectAsync("share", StatusUserSessionDeleted);

            var completed = await client.SetupAsync([3], StatusSuccess);
            client.Signer = new SmbSigner(SmbKeyDerivation.DeriveSigningKey(key));
            Check(completed.Header.SessionId == challenge.Header.SessionId && completed.Body[8..].SequenceEqual(new byte[] { 4 }));
            Check(client.Signer.Verify(completed.Packet));

            var mounted = await client.TreeConnectAsync("share");
            Check(mounted.Header.TreeId == 0 && client.Signer.Verify(mounted.Packet));
            foreach (var expectedGrant in new ushort[] { 24, 1 })
            {
                var request = client.Build(CmdEcho, [4, 0, 0, 0]);
                WriteUInt16LittleEndian(request.AsSpan(6), 1);
                WriteUInt16LittleEndian(request.AsSpan(14), 33);
                client.Signer.SignClient(request);
                await client.WritePacketAsync(request);

                var reply = await client.ReceiveAsync();
                Check(reply.Header.Status == StatusSuccess && reply.Header.Credit == expectedGrant && client.Signer.Verify(reply.Packet));
            }

            await CheckSkippedCloseAsync(client);

            var echo = await client.SendAsync(CmdEcho, [4, 0, 0, 0], signed: false, expectedStatus: StatusAccessDenied);
            Check(echo.Header.SessionId == client.SessionId);

            var invalidSignature = client.Build(CmdEcho, [4, 0, 0, 0]);
            client.Signer.SignClient(invalidSignature);
            invalidSignature[48] ^= 1;
            await client.WritePacketAsync(invalidSignature);

            var rejected = await client.ReceiveAsync();
            Check(rejected.Header.Status == StatusAccessDenied && client.Signer.Verify(rejected.Packet));
            Check(client.Signer.Verify((await client.SendAsync(CmdEcho, [4, 0, 0, 0])).Packet));

            await using var other = await Peer.ConnectAsync(server);
            await other.NegotiateAsync(DialectSMB302);
            other.SessionId = client.SessionId;
            await other.TreeConnectAsync("share", StatusUserSessionDeleted);
            await other.SetupAsync([1], StatusMoreProcessingRequired);
            await other.SetupAsync([99], StatusLogonFailure);
            await other.TreeConnectAsync("share", StatusUserSessionDeleted);
            Check(exchanges == 2);

            await client.SendAsync(CmdLogoff, [4, 0, 0, 0]);
            await client.SendAsync(CmdEcho, [4, 0, 0, 0], signed: false, expectedStatus: StatusUserSessionDeleted);
        }
        finally
        {
            await server.DisposeAsync();
        }
    }

    [Fact(DisplayName = "File, directory, metadata and related compound operations", Timeout = 12000)]
    public static async Task Files()
    {
        using var fixture = new Scratch();
        await using var server = Start(new LocalBackend(fixture.Path));
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");

        var created = await client.CreateAsync("fixture.txt", FileOverwriteIf);
        Check(ReadUInt32LittleEndian(created.Body[4..]) == FileOverwritten);

        var fileId = new WireId(created.Body[64..80]);
        Check(ReadUInt32LittleEndian((await client.WriteAsync(fileId, [1, 2, 3, 4])).Body[4..]) == 4);
        Check((await client.ReadAsync(fileId, 2, offset: 1)).Body[16..].SequenceEqual(new byte[] { 2, 3 }));
        await client.FlushAsync(fileId);
        await client.ReadAsync(fileId, 3, offset: 4, expectedStatus: StatusEndOfFile);
        await client.QueryInfoAsync(fileId, InfoFile, FileBasicInfoClass, 40);

        var standard = await client.QueryInfoAsync(fileId, InfoFile, FileStandardInfoClass, 24);
        Check(ReadUInt64LittleEndian(standard.Body[8..]) == 4 && ReadUInt64LittleEndian(standard.Body[16..]) == 4);

        var filesystem = await client.QueryInfoAsync(fileId, InfoFilesystem, FileFsSizeInformation, 10);
        Check(ReadUInt32LittleEndian(filesystem.Body[4..]) == 10);
        await client.QueryInfoAsync(fileId, InfoSecurity, 0, 100, StatusNotSupported);

        var length = new byte[8];
        WriteInt64LittleEndian(length, 2);
        await client.SetInfoAsync(fileId, FileEndOfFileInformation, length);
        Check((await client.ReadAsync(fileId, 5)).Body[16..].SequenceEqual(new byte[] { 1, 2 }));
        await client.SetInfoAsync(fileId, FileDispositionInformation, [1]);
        await client.CloseAsync(fileId);
        Check(!File.Exists(Path.Combine(fixture.Path, "fixture.txt")));
        await client.CloseAsync(fileId, StatusInvalidHandle);

        File.WriteAllText(Path.Combine(fixture.Path, "document.txt"), "data");

        var root = await client.CreateAsync("", FileOpen);
        var rootId = new WireId(root.Body[64..80]);
        var listing = await client.DirectoryAsync(rootId, "*.txt");
        Check(Utf16FromBytes(listing.Body[72..96]) == "document.txt");
        await client.DirectoryAsync(rootId, "*.txt", StatusNoMoreFiles);
        await client.DirectoryAsync(rootId, "*.txt", flags: QueryDirRestartScans);
        await client.CloseAsync(rootId);

        var first = client.Build(CmdCreate, Peer.CreateBody("document.txt", FileOpen));
        var second = client.Build(CmdClose, Peer.CloseBody(default), FlagRelatedOps);
        WriteUInt32LittleEndian(second.AsSpan(36), uint.MaxValue);
        WriteUInt64LittleEndian(second.AsSpan(40), ulong.MaxValue);

        var request = Peer.Compound(first, second);
        await client.WritePacketAsync(request);

        var reply = await client.ReceiveAsync();
        Check(reply.Header.Status == StatusSuccess && reply.Header.NextCommand > 0);

        var related = new Header();
        related.Parse(reply.Packet.AsSpan((int)reply.Header.NextCommand));
        Check(related.Status == StatusSuccess && (related.Flags & FlagRelatedOps) != 0);
        await client.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]);
        await client.FlushAsync(fileId, StatusNetworkNameDeleted);
        await client.SendAsync(CmdEcho, [4, 0, 0, 0]);
    }

    [Fact(DisplayName = "Custom backend receives SMB path spelling for open, rename and remove", Timeout = 12000)]
    public static async Task CustomBackendPaths()
    {
        var backend = new MemoryBackend();
        await using var server = Start(backend);
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");

        const string original = @"original\file";
        const string target = @"target\file";

        var created = await client.CreateAsync(original, FileOverwriteIf);
        var id = new WireId(created.Body[64..80]);
        var root = backend.Open(new OpenOptions("", CreateDisposition.Open));
        Check(root.Enumerate("*").Single().Name == original);

        var name = Utf16ToBytes(target);
        var rename = new byte[20 + name.Length];
        WriteUInt32LittleEndian(rename.AsSpan(16), (uint)name.Length);
        name.CopyTo(rename, 20);
        await client.SetInfoAsync(id, FileRenameInformation, rename);
        await client.CloseAsync(id);
        Check(root.Enumerate("*").Single().Name == target);

        var reopened = await client.CreateAsync(target, FileOpen, FileDeleteOnClose);
        await client.CloseAsync(new WireId(reopened.Body[64..80]));
        Check(!root.Enumerate("*").Any());
        root.Close();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public static async Task CreateNestedDirectoriesOverSmb(bool useSqlite)
    {
        using var scratch = new Scratch();
        using var database = useSqlite ? new SqliteBackend(Path.Combine(scratch.Path, "share.db")) : null;
        var backend = (IBackend?)database ?? new LocalBackend(scratch.Path);
        await using var server = Start(backend);
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");

        const string child = @"parent\child";

        var createChild = Peer.CreateBody(child, FileCreate, FileDirectoryFile);
        await client.SendAsync(CmdCreate, createChild, expectedStatus: StatusObjectNameNotFound);

        foreach (var path in new[] { "parent", child })
        {
            var created = await client.CreateAsync(path, FileCreate, FileDirectoryFile);
            Assert.Equal(FileCreated, ReadUInt32LittleEndian(created.Body[4..]));
            Assert.Equal(0x10u, ReadUInt32LittleEndian(created.Body[56..]) & 0x10u);
            await client.CloseAsync(new WireId(created.Body[64..80]));
        }

        await client.SendAsync(CmdCreate, createChild, expectedStatus: StatusObjectNameCollision);

        var reopened = await client.CreateAsync(child, FileOpen, FileDirectoryFile);
        Assert.Equal(FileOpened, ReadUInt32LittleEndian(reopened.Body[4..]));
        await client.CloseAsync(new WireId(reopened.Body[64..80]));
    }

    [Fact(DisplayName = "Delete on close through a contained directory link", Timeout = 12000)]
    public static async Task AliasDeleteOnClose()
    {
        using var fixture = new Scratch();
        var share = Directory.CreateDirectory(Path.Combine(fixture.Path, "share")).FullName;
        var tree = Directory.CreateDirectory(Path.Combine(share, "tree")).FullName;
        var childPath = Path.Combine(tree, "child.txt");
        File.WriteAllBytes(childPath, [3]);

        var outside = Directory.CreateDirectory(Path.Combine(fixture.Path, "outside")).FullName;
        var outsideFile = Path.Combine(outside, "child.txt");
        File.WriteAllBytes(outsideFile, [5]);
        const string smbPath = @"alias\child.txt";

        try
        {
            Directory.CreateSymbolicLink(Path.Combine(share, "alias"), "tree");
            Directory.CreateSymbolicLink(Path.Combine(share, "outside"), Path.Combine("..", "outside"));
        }
        catch (Exception error) when (OperatingSystem.IsWindows() && error.HResult == unchecked((int)0x80070522))
        {
            Console.WriteLine("SKIP Operating system denied the privilege to create symlinks.");
            return;
        }

        var backend = new LocalBackend(share);
        if (!OperatingSystem.IsWindows())
        {
            // A direct Unix VFS call can still address a literal backslash filename.
            File.WriteAllBytes(Path.Combine(share, smbPath), [4]);

            var literal = backend.Open(new OpenOptions(smbPath, CreateDisposition.Open));
            Check(literal.Stat().Name == smbPath);
            literal.Close();
        }

        await using var server = Start(backend);
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");
        await client.SendAsync(CmdCreate, Peer.CreateBody(@"outside\child.txt", FileOpen, FileDeleteOnClose), expectedStatus: StatusAccessDenied);
        Check(File.ReadAllBytes(outsideFile).SequenceEqual(new byte[] { 5 }));

        var file = await client.CreateAsync(smbPath, FileOpen, FileDeleteOnClose);
        var fileId = new WireId(file.Body[64..80]);
        Check((await client.ReadAsync(fileId, 1)).Body[16..].SequenceEqual(new byte[] { 3 }));
        await client.CloseAsync(fileId);
        Check(!File.Exists(childPath) && Directory.Exists(tree));
        Check(new DirectoryInfo(Path.Combine(share, "alias")).LinkTarget == "tree");
        if (!OperatingSystem.IsWindows())
            Check(File.ReadAllBytes(Path.Combine(share, smbPath)).SequenceEqual(new byte[] { 4 }));
    }

    [Fact(DisplayName = "Custom backend failures preserve the connection", Timeout = 12000)]
    public static async Task BackendFailures()
    {
        var direct = new WriteResultHandle();
        Check(direct.WriteWithResult(0, "abc"u8) == new HandleWriteResult(2, null));
        Check(direct.WriteWithResult(2, "c"u8) == new HandleWriteResult(0, null));

        var partial = direct.WriteWithResult(4, "xy"u8);
        Check(partial.BytesWritten == 1 && ReferenceEquals(partial.Error, direct.PartialError));
        Check(direct.WriteWithResult(6, "z"u8) is { BytesWritten: 0, Error: EndOfStreamException });
        byte[] readBuffer = [0xff, 0xff, 0xff];
        Check(direct.ReadWithError(8, readBuffer) == (1, null));

        var custom = new CustomErrorBackend().Open(new OpenOptions("read-status", CreateDisposition.Open));
        var wrapped = custom.ReadWithError(0, readBuffer);
        Check(wrapped.BytesRead == 2 && readBuffer.AsSpan().SequenceEqual(new byte[] { (byte)'a', (byte)'b', 0xff }));
        Check(wrapped.Error?.InnerException?.InnerException is HandleIoException { InnerException: AggregateException group } && group.InnerExceptions.Any(e => e is EndOfStreamException)
            && group.InnerExceptions.Any(e => e is FileNotFoundException));

        var missing = custom.ReadWithError(4, readBuffer);
        Check(missing is (2, FileNotFoundException) && readBuffer.AsSpan(0, 2).SequenceEqual("xy"u8));

        await using var server = Start(new CustomErrorBackend());
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");
        await client.SendAsync(CmdCreate, Peer.CreateBody("retryable", FileOpen), expectedStatus: StatusAccessDenied);
        foreach (var name in new[] { "native-exists", "wrapped-native-exists", "denied-native-exists" })
            await client.SendAsync(CmdCreate, Peer.CreateBody(name, FileCreate), expectedStatus: StatusObjectNameCollision);

        await client.SendAsync(CmdCreate, Peer.CreateBody("missing-native-exists", FileCreate), expectedStatus: StatusObjectNameNotFound);
        await client.SendAsync(CmdCreate, Peer.CreateBody("multiple-missing", FileOpen), expectedStatus: StatusObjectNameNotFound);
        await client.SendAsync(CmdCreate, Peer.CreateBody("closed", FileOpen), expectedStatus: StatusInvalidHandle);

        foreach (var (path, status) in new (string, uint)[]
        {
            ("native-missing", StatusObjectNameNotFound),
            ("io-native-missing", StatusObjectNameNotFound),
            ("native-collision", StatusObjectNameCollision),
            ("native-permission-closed", StatusAccessDenied),
            ("native-missing-collision", StatusObjectNameNotFound),
            ("native-network-path", OperatingSystem.IsWindows() ? StatusObjectNameNotFound : StatusAccessDenied),
            ("unrelated-hresult", StatusAccessDenied),
        })
        {
            await client.SendAsync(CmdCreate, Peer.CreateBody(path, FileOpen), expectedStatus: status);
        }

        var file = await client.CreateAsync("ordinary", FileOpen);
        var fileId = new WireId(file.Body[64..80]);
        var failedRead = await client.ReadAsync(fileId, 16, expectedStatus: StatusAccessDenied);
        Check(ReadUInt16LittleEndian(failedRead.Body) == 9);

        var data = await client.ReadAsync(fileId, 1, offset: 1);
        Check(data.Body[16..].SequenceEqual(new byte[] { 0x33 }));

        var eofFile = await client.CreateAsync("read-status", FileOpen);
        var eofId = new WireId(eofFile.Body[64..80]);
        var shortRead = await client.ReadAsync(eofId, 8);
        Check(shortRead.Body[16..].SequenceEqual("ab"u8));
        await client.ReadAsync(eofId, 8, offset: 2, expectedStatus: StatusEndOfFile);
        await client.ReadAsync(eofId, 8, offset: 3, expectedStatus: StatusObjectNameNotFound);

        var failedAfterCopy = await client.ReadAsync(eofId, 8, offset: 4, expectedStatus: StatusObjectNameNotFound);
        Check(failedAfterCopy.Body.Length == 8 && ReadUInt32LittleEndian(failedAfterCopy.Body[4..]) == 0);
        await client.ReadAsync(eofId, 8, offset: 5, expectedStatus: StatusInvalidParameter);

        var retryRead = await client.ReadAsync(eofId, 1);
        Check(retryRead.Body[16..].SequenceEqual("a"u8));
        await client.CloseAsync(eofId);

        var directory = await client.CreateAsync("", FileOpen);
        var directoryId = new WireId(directory.Body[64..80]);
        await client.DirectoryAsync(directoryId, "retryable", StatusAccessDenied);

        var listing = await client.DirectoryAsync(directoryId, "*");
        Check(Utf16FromBytes(listing.Body[72..88]) == "ordinary");

        await client.IoctlAsync(FSCTLPipeTransceive, fileId, [0], StatusAccessDenied);

        var processed = await client.IoctlAsync(FSCTLPipeTransceive, fileId, [1]);
        Check(processed.Body[^1] == 1);
        await client.CloseAsync(fileId);
        await client.CloseAsync(directoryId);
    }

    [Fact(DisplayName = "Change notifications, cancel and tree teardown", Timeout = 12000)]
    public static async Task Notifications()
    {
        using var fixture = new Scratch();
        await using var server = Start(new LocalBackend(fixture.Path));
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");

        var root = await client.CreateAsync("", FileOpen);
        var fileId = new WireId(root.Body[64..80]);
        var interim = await client.NotifyAsync(fileId);
        Check((interim.Header.Flags & FlagAsyncCommand) != 0 && interim.Header.AsyncId != 0 && interim.Header.Credit == 1);
        ChangeNotifyBatches.CheckEmptyError(interim);

        File.WriteAllText(Path.Combine(fixture.Path, "new.txt"), "content");

        var complete = await client.ReceiveAsync();
        ChangeNotifyBatches.CheckCompletion(complete, interim.Header, StatusSuccess);
        Check(ChangeNotifyBatches.ReadRecords(complete).AsSpan().SequenceEqual([(1u, "new.txt")]));

        interim = await client.NotifyAsync(fileId);
        await client.CancelAsync(interim.Header);
        complete = await client.ReceiveAsync();
        ChangeNotifyBatches.CheckCompletion(complete, interim.Header, StatusCancelled);
        ChangeNotifyBatches.CheckEmptyError(complete);

        interim = await client.NotifyAsync(fileId);
        await client.CloseAsync(fileId);
        complete = await client.ReceiveAsync();
        ChangeNotifyBatches.CheckCompletion(complete, interim.Header, StatusCancelled);
        ChangeNotifyBatches.CheckEmptyError(complete);

        root = await client.CreateAsync("", FileOpen);
        fileId = new WireId(root.Body[64..80]);

        interim = await client.NotifyAsync(fileId);
        await client.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]);
        complete = await client.ReceiveAsync();
        ChangeNotifyBatches.CheckCompletion(complete, interim.Header, StatusCancelled);
        ChangeNotifyBatches.CheckEmptyError(complete);
    }

    [Fact(DisplayName = "Share name getter order and exact IPC registration", Timeout = 12000)]
    public static async Task ShareNameGetters()
    {
        foreach (var ipcName in new[] { "ipc$", "IPC$" })
        {
            using var fixture = new Scratch();
            var reads = new List<string>();
            IShare Register(string lookup, string listed, string marker)
            {
                var root = Directory.CreateDirectory(Path.Combine(fixture.Path, marker)).FullName;
                File.WriteAllText(Path.Combine(root, "marker"), marker);

                var count = 0;
                return new NamingShare(new LocalBackend(root), () =>
                {
                    reads.Add(lookup);
                    return ++count == 1 ? lookup : listed;
                });
            }

            var useDefault = ipcName == "ipc$";
            await using var server = new SmbServer(new SmbServerOptions
            {
                EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                Shares = [Register("lookup-a", "listed-a", "0"), Register(ipcName, "ipc$", "1"), Register("lookup-b", "listed-b", "2")],
                Authentication = GuestAuthentication.CreateFactory(),
                Log = _ => { },
            });
            string[] lookupOrder = ["lookup-a", ipcName, "lookup-b"];

            var expectedReads = useDefault ? [.. lookupOrder, .. lookupOrder] : lookupOrder;
            Check(reads.SequenceEqual(expectedReads));

            using var stop = new CancellationTokenSource();
            var serving = server.ListenAndServeAsync(stop.Token);

            try
            {
                await using var client = await Peer.ConnectGuestAsync(server);
                for (var i = 0; i < lookupOrder.Length; i++)
                {
                    await client.TreeConnectAsync(lookupOrder[i]);

                    var created = await client.CreateAsync("marker", FileOpen);
                    var id = new WireId(created.Body[64..80]);
                    var read = await client.ReadAsync(id, 1);
                    Check(read.Body.Length == 17 && read.Body[16] == '0' + i);
                    await client.CloseAsync(id);
                }

                await client.TreeConnectAsync("listed-a", StatusBadNetworkName);
                await client.TreeConnectAsync("listed-b", StatusBadNetworkName);
                await client.TreeConnectAsync("IPC$");
                if (useDefault)
                {
                    var opened = await client.CreateAsync("srvsvc", FileOpen);
                    var pipe = new WireId(opened.Body[64..80]);
                    var request = Convert.FromHexString("050000031000000018000000000000000000000000000f00");
                    await client.WriteAsync(pipe, request);

                    var reply = await client.ReadAsync(pipe, 4096);
                    var expected = Srvsvc.CreateHandler([("IPC$", "Remote IPC"), ("listed-a", ""), ("ipc$", ""), ("listed-b", "")]);
                    Check(reply.Body[16..].SequenceEqual(expected(request)));
                    await client.CloseAsync(pipe);
                }
                else
                {
                    await client.SendAsync(CmdCreate, Peer.CreateBody("srvsvc", FileOpen), expectedStatus: StatusObjectNameNotFound);
                    await client.TreeConnectAsync("ipc$", StatusBadNetworkName);
                }
            }
            finally
            {
                await stop.CancelAsync();
                await serving;
            }

            Check(reads.SequenceEqual(expectedReads));
        }
    }

    [Fact(DisplayName = "IPC, SRVSVC and pipe controls", Timeout = 12000)]
    public static async Task Pipes()
    {
        using var fixture = new Scratch();
        var backend = new LocalBackend(fixture.Path);
        var other = new DiskShare("other", backend);
        IShare[] registrations = [];
        registrations =
        [
            new NamingShare(backend, () =>
            {
                registrations[1] = other;
                return "first";
            }),
            new DiskShare("share", backend),
        ];

        await using var server = new SmbServer(new SmbServerOptions { EndPoint = new IPEndPoint(IPAddress.Loopback, 0), Shares = registrations, Authentication = GuestAuthentication.CreateFactory() });
        _ = server.ListenAndServeAsync();

        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");
        await client.TreeConnectAsync("other", StatusBadNetworkName);
        await client.TreeConnectAsync("IPC$");
        Check((await client.IoctlAsync(FSCTLQueryNetworkInterfaceInfo)).Body.Length == 48);
        await client.IoctlAsync(FSCTLPipeWait);
        await client.IoctlAsync(FSCTLSrvCopychunk, expectedStatus: StatusInvalidHandle);

        var created = await client.CreateAsync(@"\PIPE\srvsvc", FileOpen);
        var pipe = new WireId(created.Body[64..80]);

        var bind = new byte[28];
        bind[0] = 5;
        bind[2] = 11;
        WriteUInt16LittleEndian(bind.AsSpan(8), (ushort)bind.Length);

        var ack = await client.IoctlAsync(FSCTLPipeTransceive, pipe, bind);
        Check(ack.Body[50] == 12);

        var enumerate = Convert.FromHexString("050000031000000018000000786543210000000000000f00");
        var enumeration = await client.IoctlAsync(FSCTLPipeTransceive, pipe, enumerate);
        var handler = Srvsvc.CreateHandler([("IPC$", "Remote IPC"), ("first", ""), ("share", "")]);
        Check(enumeration.Body[48..].SequenceEqual(handler(enumerate)));
        await client.CloseAsync(pipe);
    }

    [Fact(DisplayName = "Handle cleanup on disconnect and shutdown", Timeout = 12000)]
    public static async Task Cleanup()
    {
        var backend = new TrackingBackend();
        await using var server = Start(backend);
        await using (var client = await Peer.ConnectGuestAsync(server))
        {
            await client.TreeConnectAsync("share");

            var opened = await client.CreateAsync("kept", FileOpen);
            var id = new WireId(opened.Body[64..80]);
            await client.DirectoryAsync(id, "scan*", flags: QueryDirReturnSingle);
            Check(backend.ScanCount == 1);
            await client.NotifyAsync(id);
        }

        await backend.FirstClose.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Check(backend.OpenCount == 0 && backend.ScanCount == 0);

        await using (var client = await Peer.ConnectGuestAsync(server))
        {
            await client.TreeConnectAsync("share");

            var opened = await client.CreateAsync("kept", FileOpen);
            var id = new WireId(opened.Body[64..80]);
            await client.DirectoryAsync(id, "scan*", flags: QueryDirReturnSingle);
            await client.CloseAsync(id);
            Check(backend.OpenCount == 0 && backend.ScanCount == 0);

            opened = await client.CreateAsync("kept", FileOpen);
            id = new WireId(opened.Body[64..80]);
            await client.DirectoryAsync(id, "scan*", flags: QueryDirReturnSingle);
            Check(backend.OpenCount == 1 && backend.ScanCount == 1);
            await server.DisposeAsync();
            Check(backend.OpenCount == 0 && backend.ScanCount == 0 && server.LocalEndPoint is null);
        }
    }

    [Fact(DisplayName = "Listener-only shutdown preserves open sessions", Timeout = 12000)]
    public static async Task ListenerShutdown()
    {
        var backend = new TrackingBackend();
        var log = new System.Collections.Concurrent.ConcurrentQueue<string>();
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", backend)],
            Authentication = GuestAuthentication.CreateFactory(),
            Log = log.Enqueue,
        });
        var accepting = server.ListenAndServeAsync();
        Check(log.TryPeek(out var listening) && listening == $"SMB server listening on {server.LocalEndPoint}");

        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");
        await client.CreateAsync("kept", FileOpen);
        server.Shutdown();

        try
        {
            await accepting;
            throw new InvalidOperationException("Expected the listener accept error.");
        }
        catch (IOException)
        {
        }

        Check(server.LocalEndPoint is null && backend.OpenCount == 1);
        await server.ListenAndServeAsync(new CancellationToken(canceled: true));
        Check(server.LocalEndPoint is null && backend.OpenCount == 1);
        await client.SendAsync(CmdEcho, [4, 0, 0, 0]);

        await server.DisposeAsync();
        Check(backend.OpenCount == 0);
    }

    private static async Task CheckSkippedCloseAsync(Peer client)
    {
        var open = client.Build(CmdCreate, Peer.CreateBody("missing.txt", FileOpen));
        var closeBody = Peer.CloseBody(default);
        closeBody.AsSpan(8, 16).Fill(0xff);

        var close = client.Build(CmdClose, closeBody, FlagRelatedOps);
        WriteUInt32LittleEndian(close.AsSpan(36), uint.MaxValue);
        WriteUInt64LittleEndian(close.AsSpan(40), ulong.MaxValue);

        var compound = Peer.Compound(open, close);
        var next = (int)ReadUInt32LittleEndian(open.AsSpan(20));
        client.Signer!.SignClient(compound.AsSpan(0, next));
        client.Signer.SignClient(compound.AsSpan(next));
        await client.WritePacketAsync(compound);

        var response = await client.ReceiveAsync();
        Check(response.Header.Command == CmdCreate && response.Header.Status == StatusObjectNameNotFound);

        var offset = (int)response.Header.NextCommand;
        Check(offset == HeaderSize + 8 && response.Packet.Length == offset + HeaderSize + 8);
        byte[] errorBody = [9, 0, 0, 0, 0, 0, 0, 0];
        Check(response.Body[..8].SequenceEqual(errorBody));
        Check(client.Signer.Verify(response.Packet.AsSpan(0, offset)));

        var skipped = new Header();
        skipped.Parse(response.Packet.AsSpan(offset));
        Check(skipped.Command == CmdClose && skipped.Status == response.Header.Status && skipped.NextCommand == 0);
        Check(skipped.SessionId == ulong.MaxValue && skipped.TreeId == uint.MaxValue);
        Check((skipped.Flags & (FlagRelatedOps | FlagSigned)) == (FlagRelatedOps | FlagSigned));
        Check(client.Signer.Verify(response.Packet.AsSpan(offset)));
        Check(response.Packet.AsSpan(offset + HeaderSize).SequenceEqual(errorBody));
    }

    private static async Task Locks(bool serverRequiresSigning)
    {
        using var fixture = new Scratch();
        var accounts = new MemoryCredentials();
        accounts.Add("TEST", "alice", "secret");

        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(fixture.Path))],
            Authentication = NtlmServer.CreateFactory(accounts, "SRV"),
            RequireSigning = serverRequiresSigning,
        });
        _ = server.ListenAndServeAsync();

        await using var client = await Peer.ConnectAsync(server);
        var clientSecurityMode = (byte)(serverRequiresSigning ? SigningEnabled : SigningRequired);
        var negotiate = await client.NegotiateAsync([DialectSMB302], clientSecurityMode, default, CapLargeMTU);
        Check(ReadUInt16LittleEndian(negotiate.Body[2..]) == (serverRequiresSigning ? SigningEnabled | SigningRequired : SigningEnabled));
        await client.AuthenticateNtlmAsync("alice", "secret", "TEST", clientSecurityMode);
        CheckSigned(await client.TreeConnectAsync("share"));
        const byte exclusive = 0x08;
        const byte batch = 0x09;

        var first = await client.SendAsync(CmdCreate, Peer.SharedFileCreateBody("lock.txt", FileOverwriteIf, exclusive));
        Check(first.Body[2] == 0);
        CheckSigned(first);

        var firstId = new WireId(first.Body[64..80]);
        var second = await client.SendAsync(CmdCreate, Peer.SharedFileCreateBody("lock.txt", FileOpen, batch));
        Check(second.Body[2] == 0);
        CheckSigned(second);

        var secondId = new WireId(second.Body[64..80]);
        Check(firstId != secondId);

        var acknowledgment = Peer.OplockAcknowledgmentBody(firstId);
        await CheckAcknowledgment(acknowledgment[..23], StatusInvalidParameter);

        var badStructureSize = acknowledgment.ToArray();
        WriteUInt16LittleEndian(badStructureSize, 36);
        await CheckAcknowledgment(badStructureSize, StatusInvalidParameter);
        await CheckAcknowledgment(acknowledgment, StatusInvalidDeviceState);

        var wrongPersistentId = acknowledgment.ToArray();
        wrongPersistentId[8] ^= 1;
        await CheckAcknowledgment(wrongPersistentId, StatusFileClosed);

        var ownerTree = client.TreeId;
        CheckSigned(await client.TreeConnectAsync("share"));
        Check(client.TreeId != ownerTree);
        await CheckAcknowledgment(acknowledgment, StatusFileClosed);
        CheckSigned(await client.SendAsync(CmdTreeDisconnect, [4, 0, 0, 0]));
        client.TreeId = ownerTree;

        const uint exclusiveLock = LockFlagExclusiveLock | LockFlagFailImmediately;
        const uint sharedLock = LockFlagSharedLock | LockFlagFailImmediately;
        await client.WriteAsync(firstId, "test"u8.ToArray());
        CheckSignedLock(await client.LockAsync(firstId, exclusiveLock));
        CheckSignedLock(await client.LockAsync(secondId, exclusiveLock, StatusLockNotGranted));
        CheckSigned(await client.ReadAsync(secondId, 4, expectedStatus: StatusLockConflict));
        CheckSigned(await client.SendAsync(CmdWrite, Peer.WriteBody(secondId, [0]), expectedStatus: StatusLockConflict));
        Check((await client.ReadAsync(firstId, 4)).Body[16..].SequenceEqual("test"u8));
        await client.CloseAsync(firstId);
        await CheckAcknowledgment(acknowledgment, StatusFileClosed);
        CheckSignedLock(await client.LockAsync(secondId, sharedLock));

        var reopened = new WireId((await client.CreateAsync("lock.txt", FileOpen)).Body[64..80]);
        Check((await client.ReadAsync(reopened, 4)).Body[16..].SequenceEqual("test"u8));
        CheckSigned(await client.SendAsync(CmdWrite, Peer.WriteBody(reopened, [0]), expectedStatus: StatusLockConflict));
        CheckSignedLock(await client.LockAsync(reopened, exclusiveLock, StatusLockNotGranted));
        CheckSignedLock(await client.LockAsync(reopened, exclusiveLock, offset: 100, length: 4));
        await client.CloseAsync(secondId);
        CheckSignedLock(await client.LockAsync(reopened, exclusiveLock));
        CheckSignedLock(await client.LockAsync(reopened, LockFlagUnlock));
        await client.CloseAsync(reopened);

        // A lease request with a read/write/handle caching context still opens the file.
        var leaseRequest = Peer.SharedFileCreateBody("lock.txt", FileOpen, requestedOplock: 0xff);
        var contextOffset = (leaseRequest.Length + 7) & ~7;
        Array.Resize(ref leaseRequest, contextOffset + 56);
        WriteUInt32LittleEndian(leaseRequest.AsSpan(48), (uint)(HeaderSize + contextOffset));
        WriteUInt32LittleEndian(leaseRequest.AsSpan(52), 56);
        WriteUInt16LittleEndian(leaseRequest.AsSpan(contextOffset + 4), 16);
        WriteUInt16LittleEndian(leaseRequest.AsSpan(contextOffset + 6), 4);
        WriteUInt16LittleEndian(leaseRequest.AsSpan(contextOffset + 10), 24);
        WriteUInt32LittleEndian(leaseRequest.AsSpan(contextOffset + 12), 32);
        "RqLs"u8.CopyTo(leaseRequest.AsSpan(contextOffset + 16));
        Guid.NewGuid().TryWriteBytes(leaseRequest.AsSpan(contextOffset + 24, 16));
        WriteUInt32LittleEndian(leaseRequest.AsSpan(contextOffset + 40), 7);

        var lease = await client.SendAsync(CmdCreate, leaseRequest);
        CheckSigned(lease);
        Check(lease.Body[2] == 0 && ReadUInt32LittleEndian(lease.Body[84..]) == 0);
        CheckSigned(await client.CloseAsync(new WireId(lease.Body[64..80])));
        CheckSigned(await client.SendAsync(CmdLogoff, [4, 0, 0, 0]));

        void CheckSigned(Peer.Reply reply) => Check(reply.Header.SessionId == client.SessionId && (reply.Header.Flags & FlagSigned) != 0 && client.Signer!.Verify(reply.Packet));

        async Task CheckAcknowledgment(byte[] body, uint status)
        {
            var reply = await client.SendAsync(CmdOplockBreak, body, expectedStatus: status);
            CheckSigned(reply);
            Check(reply.Header.TreeId == client.TreeId && reply.Body.SequenceEqual(new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }));
        }

        void CheckSignedLock(Peer.Reply reply)
        {
            CheckSigned(reply);
            Check(reply.Header.Command == CmdLock);
            Check(reply.Body.SequenceEqual(reply.Header.Status == StatusSuccess ? new byte[] { 4, 0, 0, 0 } : new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }));
        }
    }

    private static SmbServer Start(IBackend backend)
    {
        var server = new SmbServer(new SmbServerOptions { EndPoint = new IPEndPoint(IPAddress.Loopback, 0), Shares = [new DiskShare("share", backend)], Authentication = GuestAuthentication.CreateFactory() });
        _ = server.ListenAndServeAsync();
        return server;
    }

    private static void Check(bool ok, [System.Runtime.CompilerServices.CallerArgumentExpression(nameof(ok))] string? condition = null)
    {
        if (!ok)
            throw new InvalidOperationException($"Assertion failed ({condition}).");
    }
}

internal sealed class NamingShare : IShare
{
    private readonly Func<string> _readName;

    public string Name => _readName();
    public IBackend Backend { get; }

    public NamingShare(IBackend backend, Func<string> readName)
    {
        _readName = readName;
        Backend = backend;
    }
}

internal sealed class Scratch : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory();

    public string Path => _directory.FullName;

    public void Dispose() => _directory.Delete(recursive: true);
}

internal sealed class TwoStepAuthentication : IAuthenticator
{
    private readonly byte[] _key;

    private int _calls;

    public TwoStepAuthentication(byte[] key)
    {
        _key = key;
    }

    public ValueTask<AcceptResult> AcceptAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var step = ++_calls;
        return token.Span switch
        {
            [1] when step == 1 => ValueTask.FromResult(new AcceptResult(outputToken: [2])),
            [3] when step == 2 => ValueTask.FromResult(new AcceptResult([4], new Identity("fixture"), _key)),
            _ => throw new LogonFailedException(),
        };
    }
}

internal sealed class TrackingBackend : IBackend
{
    public int OpenCount;
    public int ScanCount;

    public TaskCompletionSource FirstClose { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref OpenCount);
        return new TrackingHandle(this, options.Path);
    }

    private sealed class TrackingHandle : IHandle
    {
        private readonly TrackingBackend _backend;
        private readonly string _path;

        public TrackingHandle(TrackingBackend backend, string path)
        {
            _backend = backend;
            _path = path;
        }

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) => 0;
        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) => buffer.Length;
        public FileInfo Stat(CancellationToken cancellationToken) => new FileInfo(_path, 0, true, 0, default, default, default, default);
        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken)
        {
            if (pattern != "scan*")
                yield break;

            Interlocked.Increment(ref _backend.ScanCount);
            try
            {
                yield return new FileInfo { Name = "scan1" };
                yield return new FileInfo { Name = "scan2" };
            }
            finally
            {
                Interlocked.Decrement(ref _backend.ScanCount);
            }
        }
        public void Close(CancellationToken cancellationToken)
        {
            Interlocked.Decrement(ref _backend.OpenCount);
            _backend.FirstClose.TrySetResult();
        }
    }
}

internal sealed class CustomErrorBackend : IBackend
{
    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default) =>
        options.Path switch
        {
            "write-results" => new WriteResultHandle(),
            "transceive" => OpenCountingPipe(options, cancellationToken),
            "retryable" => throw new CustomBackendException(),
            "missing" => throw Context(new FileNotFoundException()),
            "missing-directory" => throw Context(new DirectoryNotFoundException()),
            "exists" => throw Context(new ObjectNameCollisionException(options.Path)),
            "native-network-path" => throw Context(new Win32Exception(53)),
            "unrelated-hresult" => throw Context(new IOException("Application error.", unchecked((int)0x80040002))),
            "native-missing" => throw Context(new Win32Exception(2)),
            "io-native-missing" => throw Context(new IOException("Storage path is missing.", OperatingSystem.IsWindows() ? unchecked((int)0x80070003) : 2)),
            "native-collision" => throw Context(new Win32Exception(OperatingSystem.IsWindows() ? 183 : 17)),
            "native-permission-closed" => throw Context(new AggregateException(new ObjectDisposedException(options.Path), new Win32Exception(OperatingSystem.IsWindows() ? 5 : 13))),
            "native-missing-collision" => throw Context(new AggregateException(ExclusiveCreateError(), new Win32Exception(2))),
            "native-exists" => throw ExclusiveCreateError(),
            "wrapped-native-exists" => throw Context(ExclusiveCreateError()),
            "denied-native-exists" => throw Context(new AggregateException(new UnauthorizedAccessException(), ExclusiveCreateError())),
            "missing-native-exists" => throw Context(new AggregateException(ExclusiveCreateError(), new FileNotFoundException())),
            "permission" => throw Context(new UnauthorizedAccessException()),
            "closed" => throw Context(new ObjectDisposedException(options.Path)),
            "eof" => throw Context(new EndOfStreamException()),
            "multiple-missing" => throw Context(new AggregateException(new EndOfStreamException(), new AggregateException(new ObjectNameCollisionException(options.Path), new FileNotFoundException()))),
            "multiple-denied" => throw Context(new AggregateException(new ObjectDisposedException(options.Path), new UnauthorizedAccessException())),
            "multiple-closed" => throw Context(new AggregateException(new EndOfStreamException(), new ObjectDisposedException(options.Path))),
            "unknown" => throw Context(new CustomBackendException()),
            _ => new Handle(options.Path),
        };

    private static IOException Context(Exception cause) => new IOException("Opening backend file failed.", new IOException("Storage error.", cause));

    private static IOException ExclusiveCreateError()
    {
        using var root = new Scratch();
        var path = Path.Combine(root.Path, "existing");
        File.WriteAllText(path, "seed");

        try
        {
            using var file = File.Open(path, FileMode.CreateNew);
        }
        catch (IOException error)
        {
            return error;
        }

        throw new InvalidOperationException("Exclusive creation unexpectedly replaced the existing file.");
    }

    private static IHandle OpenCountingPipe(OpenOptions options, CancellationToken cancellationToken)
    {
        var pipes = new PipeBackend();
        byte calls = 0;
        pipes.Register(options.Path, input =>
        {
            calls++;
            return input is [0] ? null : [calls, .. input, 0xa5];
        });
        return pipes.Open(options, cancellationToken);
    }

    private sealed class Handle : IReadResultHandle, IPipeProcessor
    {
        private readonly string _path;

        public Handle(string path)
        {
            _path = path;
        }

        public HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            if (_path != "read-status")
                return new HandleReadResult(Read(offset, buffer, cancellationToken), false);

            var missing = new FileNotFoundException();
            if (offset == 0)
            {
                var final = "ab"u8[..Math.Min(2, buffer.Length)];
                final.CopyTo(buffer);
                throw Context(new HandleIoException(final.Length, new AggregateException(missing, new EndOfStreamException())));
            }

            if (offset == 2)
                throw Context(new AggregateException(missing, new EndOfStreamException()));
            if (offset == 5)
                throw new HandleIoException(buffer.Length + 1, new EndOfStreamException());

            if (offset == 4)
            {
                var prefix = "xy"u8[..Math.Min(2, buffer.Length)];
                prefix.CopyTo(buffer);
                throw new HandleIoException(prefix.Length, missing);
            }

            throw Context(missing);
        }

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            if (offset == 0)
                throw new TimeoutException("The backend could not read the file in time.");

            buffer[0] = 0x33;
            return 1;
        }

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) => buffer.Length;
        public void Close(CancellationToken cancellationToken) { }

        public FileInfo Stat(CancellationToken cancellationToken) => new FileInfo(_path, 2, _path.Length == 0 || _path == "byte-names", 0, default, default, default, default);

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken)
        {
            if (pattern == "retryable")
                throw new CustomBackendException();

            if (_path == "byte-names")
            {
                var file = new FileInfo("", 0, false, 0, default, default, default, default);
                yield return file.WithUtf8Name([0xe2, 0x82, 0x41, 0xe6, 0xb0, 0xb4, 0xf0, 0x9f, 0x8c, 0xb2]);
                yield return file with { Name = "文🌲" };
                yield break;
            }

            yield return new FileInfo("ordinary", 2, false, 0, default, default, default, default);
        }

        public byte[] ProcessPipe(ReadOnlySpan<byte> input, CancellationToken cancellationToken) => input[0] == 0 ? throw new CustomBackendException() : input.ToArray();
    }

    private sealed class CustomBackendException : Exception;
}
