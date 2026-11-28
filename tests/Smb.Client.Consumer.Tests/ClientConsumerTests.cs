using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Smb.Authentication;
using Smb.Client;
using Smb.Cryptography;
using Smb.Transport;
using Smb.Wire;
using static Smb.Wire.WireConstants;

public sealed class ClientConsumerTests
{
    private const string FixtureDomain = "FIXTURE";
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(15);
    private static readonly ExpectedDial FirstDial = new(SmbDialect.Smb210, true, Guid.Empty, "first", "first-password",
        new CreditTrace(126, 126, 126, [1]));

    [Fact]
    public static async Task DialerSnapshotsSettingsForEachConnectionAsync()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TestTimeout);
        var token = timeout.Token;
        using var deadline = new SmbDeadline(DateTimeOffset.UtcNow + TestTimeout, token);
        var explicitGuid = new Guid(Convert.FromHexString("00112233445566778899AABBCCDDEEFF"));
        var second = new ExpectedDial(SmbDialect.Smb202, false, explicitGuid, "second", "second-password",
            new CreditTrace(5, 5, 5, [1]));
        using var firstUser = new NtlmInitiator(FirstDial.User, FirstDial.Password, FixtureDomain);
        using var secondUser = new NtlmInitiator(second.User, second.Password, FixtureDomain);

        var template = new Negotiator { SpecifiedDialect = SmbDialect.Smb210, RequireMessageSigning = true };
        var dialer = new Dialer { Negotiator = template, Initiator = firstUser };
        template.ClientGuid = explicitGuid;
        template.SpecifiedDialect = SmbDialect.Smb202;
        template.RequireMessageSigning = false;
        Assert.Equal(Guid.Empty, dialer.Negotiator.ClientGuid);

        var generated = await CheckDialAsync(FirstDial, listener => dialer.ConnectAsync("127.0.0.1", Port(listener), token),
            token, duringNegotiation: () =>
            {
                Assert.Equal(Guid.Empty, dialer.Negotiator.ClientGuid);
                dialer.MaxCreditBalance = 7;
                dialer.Negotiator.RequireMessageSigning = false;
                dialer.Negotiator.ClientGuid = explicitGuid;
                dialer.Negotiator.SpecifiedDialect = SmbDialect.Smb202;
                dialer.Initiator = secondUser;
            });

        await CheckDialAsync(second, async listener =>
            await dialer.DialWithDeadlineAsync(await OpenSocketAsync(listener, token), deadline), token);

        var replacement = new Negotiator { ClientGuid = explicitGuid, SpecifiedDialect = SmbDialect.Smb202 };
        dialer.Negotiator = replacement;
        replacement.ClientGuid = Guid.Empty;
        await CheckDialAsync(second, async listener =>
            await dialer.DialAsync(new NetworkStream(await OpenSocketAsync(listener, token), ownsSocket: true), "loopback",
                cancellationToken: token), token);

        dialer.MaxCreditBalance = 0;
        dialer.Negotiator.ClientGuid = Guid.Empty;
        dialer.Negotiator.SpecifiedDialect = SmbDialect.Smb210;
        dialer.Negotiator.RequireMessageSigning = true;
        dialer.Initiator = firstUser;
        var regenerated = await CheckDialAsync(FirstDial, ConnectWithDeadlineAsync, token);
        Assert.NotEqual(generated, regenerated);
        Assert.Equal(Guid.Empty, dialer.Negotiator.ClientGuid);
        var nextGenerated = await CheckDialAsync(FirstDial, ConnectWithDeadlineAsync, token);
        Assert.NotEqual(regenerated, nextGenerated);

        Task<SmbSession> ConnectWithDeadlineAsync(TcpListener listener) =>
            dialer.ConnectWithDeadlineAsync("127.0.0.1", deadline, Port(listener));
    }

    [Fact]
    public static Task SessionSetupRejectsCorruptSignatureAsync() =>
        CheckGrantsAsync(0, FirstDial.Credits, corruptSignature: true);

    [Fact]
    public static Task DefaultCreditBalanceTracksPartialGrantsAsync() =>
        CheckGrantsAsync(0, new CreditTrace(123, 121, 120, [4], challengeGrant: 3, finalGrant: 2));

    [Fact]
    public static Task ConfiguredCreditBalanceTracksPartialGrantsAsync() =>
        CheckGrantsAsync(7, new CreditTrace(2, 1, 1, [4], challengeGrant: 2));

    [Fact]
    public static Task NegotiateOvergrantLeavesMinimumCreditRequestAsync() =>
        CheckGrantsAsync(7, new CreditTrace(1, 1, 1, [9], challengeGrant: 2));

    [Fact]
    public static Task WildcardRetryAccountsForBothNegotiateGrantsAsync() =>
        CheckGrantsAsync(7, new CreditTrace(3, 2, 2, [1, 2], challengeGrant: 2));

    [Fact]
    public static Task WildcardRetryAcceptsZeroCreditGrantAsync() =>
        CheckGrantsAsync(7, new CreditTrace(5, 4, 4, [2, 0], challengeGrant: 2));

    [Fact]
    public static Task ConsecutiveWildcardRetriesAccountForAllNegotiateGrantsAsync() =>
        CheckGrantsAsync(7, new CreditTrace(3, 2, 2, [1, 1, 1], challengeGrant: 2));

    [Fact]
    public static Task WildcardRetryPreservesConcurrentDialectChangeAsync() =>
        CheckGrantsAsync(7, new CreditTrace(3, 2, 2, [1, 2], challengeGrant: 2), editDuringFallback: true);

    [Fact]
    public static Task OneCreditCoversSessionSetupAndLogoffAsync() =>
        CheckGrantsAsync(1, new CreditTrace(1, 1, 1, [1]));

    [Fact]
    public static Task SessionSetupContinuesAfterZeroCreditChallengeAsync() =>
        CheckGrantsAsync(1, new CreditTrace(1, 2, 2, [1], challengeGrant: 0));

    [Fact]
    public static Task FileIoRecoversAfterZeroCreditStartupGrantsAsync() =>
        CheckGrantsAsync(1, new CreditTrace(2, 3, 4, [0], challengeGrant: 0, finalGrant: 0, ioCredits: 1));

    [Fact]
    public static Task FileIoRespectsBalanceAfterNegotiateOvergrantAsync() =>
        CheckGrantsAsync(7, new CreditTrace(1, 1, 2, [9], challengeGrant: 2, finalGrant: 0, ioCredits: 7));

    [Fact]
    public static Task FileIoRespectsBalanceAfterWildcardAndZeroSetupGrantsAsync() =>
        CheckGrantsAsync(7, new CreditTrace(1, 2, 3, [0, 6], challengeGrant: 0, finalGrant: 0, ioCredits: 7));

    [Fact]
    public static Task TreeAndFileLifecycleWithOneCreditAsync() =>
        CheckGrantsAsync(1, new CreditTrace(1, 1, 1, [1]), scenario: CreditScenario.Lifecycle);

    [Fact]
    public static Task PendingReadAppliesCreditsBeforeCompletionAsync() =>
        CheckGrantsAsync(2, new CreditTrace(1, 1, 1, [1], ioCredits: 2), scenario: CreditScenario.Pending);

    [Fact]
    public static Task FileErrorsPreserveCreditsForLaterOperationsAsync() =>
        CheckGrantsAsync(2, new CreditTrace(1, 1, 1, [1], ioCredits: 2), scenario: CreditScenario.FileErrors);

    [Fact]
    public static Task ReadFileReportsDataAndErrorsThroughShareAndDirFsAsync() =>
        CheckGrantsAsync(1, new CreditTrace(1, 1, 1, [1], ioCredits: 1), scenario: CreditScenario.ReadFileResults);

    [Fact]
    public static async Task CanCancelFinalSessionSetupAfterZeroCreditChallengeAsync()
    {
        using var cancelFinalSetup = new CancellationTokenSource();
        await CheckGrantsAsync(1, new CreditTrace(1, 2, 2, [1], challengeGrant: 0), cancelFinalSetup);
    }

    private static async Task CheckGrantsAsync(ushort balance, CreditTrace credits, CancellationTokenSource? cancelFinalSetup = null,
        bool editDuringFallback = false, CreditScenario scenario = CreditScenario.Startup, bool corruptSignature = false)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TestTimeout);
        var token = timeout.Token;
        using var firstUser = new NtlmInitiator(FirstDial.User, FirstDial.Password, FixtureDomain);
        var offered = credits.NegotiateGrants.Length == 1 ? SmbDialect.Smb210 : SmbDialect.Smb202;
        var creditDialer = new Dialer
        {
            MaxCreditBalance = balance,
            Negotiator = new Negotiator { SpecifiedDialect = offered, RequireMessageSigning = true },
            Initiator = firstUser,
        };
        await CheckDialAsync(FirstDial with { Credits = credits }, listener =>
            creditDialer.ConnectAsync("127.0.0.1", Port(listener), cancelFinalSetup?.Token ?? token), token,
            duringNegotiation: editDuringFallback ? () => creditDialer.Negotiator.SpecifiedDialect = SmbDialect.Smb300 : null,
            corruptSignature: corruptSignature, cancelFinalSetup: cancelFinalSetup, scenario: scenario);
        if (credits.NegotiateGrants.Length > 1)
        {
            var next = editDuringFallback ? SmbDialect.Smb300 : SmbDialect.Smb210;
            Assert.Equal(next, creditDialer.Negotiator.SpecifiedDialect);
            if (!editDuringFallback)
                await CheckDialAsync(FirstDial with { Credits = new CreditTrace(5, 5, 5, [1]) },
                    listener => creditDialer.ConnectAsync("127.0.0.1", Port(listener), token), token);
        }
    }

    private static async Task<Guid> CheckDialAsync(ExpectedDial expected, Func<TcpListener, Task<SmbSession>> start,
        CancellationToken token, Action? duringNegotiation = null, bool corruptSignature = false,
        CancellationTokenSource? cancelFinalSetup = null, CreditScenario scenario = CreditScenario.Startup)
    {
        const ulong sessionId = 13;
        const int bytesPerCredit = 64 * 1024;
        const uint maxIo = 1024 * 1024;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var dialing = start(listener);
        using var peer = await listener.AcceptSocketAsync(token);
        await using var transport = new DirectTcpConnection(peer, DirectTcpRole.Server);

        var credits = expected.Credits;
        ulong nextMessageId = 0;
        var wireGuid = Guid.Empty;
        var securityMode = expected.SigningRequired ? SigningRequired : SigningEnabled;
        ushort negotiateRequest = 1;
        for (var round = 0; round < credits.NegotiateGrants.Length; round++)
        {
            var (negotiate, packet) = await ReceiveAsync(transport, CmdNegotiate, token);
            CheckHeader(negotiate, negotiateRequest);
            Assert.True(negotiate.SessionId == 0 && negotiate.TreeId == 0 && negotiate.Flags == 0, "NEGOTIATE header");
            var request = new NegotiateRequest();
            request.Parse(packet.AsMemory(HeaderSize));
            var wildcard = round + 1 < credits.NegotiateGrants.Length;
            var offered = wildcard && round == 0 ? SmbDialect.Smb202 : expected.Dialect;
            Assert.True(request.Dialects is [var dialect] && dialect == (ushort)offered, "offered dialect");
            Assert.True(request.SecurityMode == securityMode, "NEGOTIATE signing mode");
            var clientGuid = request.ClientGuid;
            wireGuid = new Guid(clientGuid);
            Assert.True(wireGuid != Guid.Empty && (expected.ClientGuid == Guid.Empty || wireGuid == expected.ClientGuid), "wire GUID");
            if (round == 0)
                duringNegotiation?.Invoke();

            var response = new NegotiateResponse
            {
                DialectRevision = wildcard ? DialectWildcard : (ushort)expected.Dialect,
                SecurityMode = SigningEnabled,
                Capabilities = credits.IoCredits == 0 ? 0U : CapLargeMTU,
                MaxReadSize = maxIo,
                MaxWriteSize = maxIo,
                MaxTransactSize = maxIo,
            };
            var grant = credits.NegotiateGrants[round];
            await RespondAsync(negotiate, response.Append, grant: grant);
            negotiateRequest = (ushort)(1 + Math.Max(0, negotiateRequest - grant));
        }

        nextMessageId = 1;
        var credentials = new MemoryCredentials();
        credentials.Add(FixtureDomain, expected.User, expected.Password);
        var acceptor = new NtlmServer(credentials, FixtureDomain);
        var (setup, initial) = await ReceiveAsync(transport, CmdSessionSetup, token);
        CheckHeader(setup, credits.InitialRequest);
        Assert.True(setup.SessionId == 0 && setup.TreeId == 0 && setup.Flags == 0, "first SESSION_SETUP header");
        var setupRequest = new SessionSetupRequest();
        setupRequest.Parse(initial);
        Assert.True(setupRequest.SecurityMode == securityMode, "SESSION_SETUP signing mode");
        var challenge = await acceptor.AcceptAsync(setupRequest.SecurityBuffer, token);
        await RespondAsync(setup, new SessionSetupResponse { SecurityBuffer = challenge.OutputToken! }.Append,
            StatusMoreProcessingRequired, sessionId, grant: credits.ChallengeGrant);

        var (authenticate, final) = await ReceiveAsync(transport, CmdSessionSetup, token);
        CheckHeader(authenticate, credits.FinalRequest);
        Assert.True(authenticate.SessionId == sessionId && authenticate.TreeId == 0 && authenticate.Flags == 0,
            "final SESSION_SETUP header");
        if (cancelFinalSetup is not null)
        {
            cancelFinalSetup.Cancel();
            var error = await Assert.ThrowsAsync<SmbContextException>(async () =>
            {
                await using var rejected = await dialing.WaitAsync(token);
            });
            Assert.False(error.IsTimeout);
            Assert.Equal(cancelFinalSetup.Token, error.CancellationToken);
            using var unexpected = await transport.ReadMessageAsync(token);
            Assert.Null(unexpected);
            return wireGuid;
        }

        setupRequest.Parse(final);
        Assert.True(setupRequest.SecurityMode == securityMode, "final SESSION_SETUP signing mode");
        var completed = await acceptor.AcceptAsync(setupRequest.SecurityBuffer, token);
        Assert.True(completed.Identity?.Username == expected.User && completed.SessionKey is not null, "authenticated account");
        using var signer = new SmbSigner(completed.SessionKey, SmbSigningAlgorithm.HmacSha256);
        await RespondAsync(authenticate, new SessionSetupResponse { SecurityBuffer = completed.OutputToken! }.Append,
            session: sessionId, signer: signer, grant: credits.FinalGrant);

        if (corruptSignature)
        {
            var error = await Assert.ThrowsAsync<SmbInvalidResponseException>(async () =>
            {
                await using var rejected = await dialing;
            });
            Assert.Equal("unverified packet returned", error.RawMessage);
            return wireGuid;
        }

        await using var session = await dialing;
        Assert.True(session.Dialect == expected.Dialect && session.RequiresSigning == expected.SigningRequired, "session settings");
        if (scenario == CreditScenario.Lifecycle)
        {
            await CheckLifecycleAsync();
            await LogoffAsync(request: 8, grant: 0);
        }
        else if (scenario is CreditScenario.Pending or CreditScenario.FileErrors)
        {
            var logoffRequest = await CheckFileCreditsAsync(scenario);
            await LogoffAsync(logoffRequest, grant: 0);
        }
        else
        {
            if (scenario == CreditScenario.ReadFileResults)
                await CheckReadFileResultsAsync();
            else if (credits.IoCredits != 0)
                await CheckFileIoAsync();
            await LogoffAsync(credits.IoCredits == 0 ? credits.FirstOperationRequest : (ushort)1, grant: 1);
        }
        return wireGuid;

        async Task LogoffAsync(ushort request, ushort grant)
        {
            var logoff = session.LogoffAsync(token);
            var (header, _) = await ReceiveSignedAsync(CmdLogoff, request);
            await RespondAsync(header, new LogoffResponse().Append, signer: signer, grant: grant);
            await logoff;
        }

        async Task CheckLifecycleAsync()
        {
            var fileId = new WireId([1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
            await CheckTreeAsync("./share", $@"\\127.0.0.1:{Port(listener)}\share",
                treeId: 17, connectRequest: 1, connectGrant: 0, createRequest: 2);
            await CheckTreeAsync("//fixture/Share", @"\\fixture\Share",
                treeId: 18, connectRequest: 5, connectGrant: 1, createRequest: 5);

            async Task CheckTreeAsync(string shareName, string expectedPath, uint treeId,
                ushort connectRequest, ushort connectGrant, ushort createRequest)
            {
                var mounting = session.MountAsync(shareName, token);
                var (tree, treePacket) = await ReceiveSignedAsync(CmdTreeConnect, connectRequest);
                var mount = new TreeConnectRequest();
                mount.Parse(treePacket);
                Assert.True(Encoding.Unicode.GetString(mount.Path.Span) == expectedPath, "normalized TREE_CONNECT path");
                await RespondAsync(tree, new TreeConnectResponse { ShareType = ShareTypeDisk }.Append,
                    signer: signer, grant: connectGrant, tree: treeId);
                var share = await mounting;
                Assert.True(share.Path == expectedPath, "mounted share path");

                var creating = share.CreateAsync("credits.bin", token);
                var (create, _) = await ReceiveSignedAsync(CmdCreate, createRequest, tree: treeId);
                await RespondAsync(create, new CreateResponse { FileId = fileId }.Append, signer: signer, grant: 0);
                var file = await creating;

                await CheckEmptyBalanceAsync(share);

                var closing = file.CloseAsync(token);
                var (closeHeader, _) = await ReceiveSignedAsync(CmdClose, (ushort)(createRequest + 1), tree: treeId);
                await RespondAsync(closeHeader, new CloseResponse().Append, signer: signer, grant: 0);
                await closing;

                var unmounting = share.UnmountAsync(token);
                var (disconnect, _) = await ReceiveSignedAsync(CmdTreeDisconnect, (ushort)(createRequest + 2), tree: treeId);
                await RespondAsync(disconnect, new TreeDisconnectResponse().Append, signer: signer, grant: 0);
                await unmounting;
            }
        }

        async Task CheckFileIoAsync()
        {
            const uint treeId = 17;
            const ulong fileOffset = 7;
            const string sharePath = @"\\fixture\share";
            const string fileName = "credits.bin";
            var fileId = new WireId([1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
            var mounting = session.MountAsync(sharePath, token);
            var (tree, treePacket) = await ReceiveSignedAsync(CmdTreeConnect, credits.FirstOperationRequest);
            var mount = new TreeConnectRequest();
            mount.Parse(treePacket);
            Assert.True(Encoding.Unicode.GetString(mount.Path.Span) == sharePath, "TREE_CONNECT path");
            await RespondAsync(tree, new TreeConnectResponse { ShareType = ShareTypeDisk }.Append,
                signer: signer, grant: credits.FirstOperationRequest, tree: treeId);
            var share = await mounting;

            var creating = share.CreateAsync(fileName, token);
            var (createHeader, createPacket) = await ReceiveSignedAsync(CmdCreate, tree: treeId);
            var create = new CreateRequest();
            create.Parse(createPacket);
            Assert.True(Encoding.Unicode.GetString(create.Name.Span) == fileName && create.CreateDisposition == FileOverwriteIf,
                "CREATE path and disposition");
            await RespondAsync(createHeader, new CreateResponse { FileId = fileId }.Append, signer: signer);
            var file = await creating;

            var window = credits.IoCredits * bytesPerCredit;
            var contents = new byte[window + 3];
            for (var i = 0; i < contents.Length; i++)
                contents[i] = (byte)(17 * i + 3);

            var writing = file.WriteAtAsync(contents, (long)fileOffset, token).AsTask();
            await CheckWriteAsync(0, window, credits.IoCredits);
            await CheckWriteAsync(window, 3, 1);
            Assert.True(await writing == contents.Length, "write count");

            var readback = new byte[contents.Length];
            var reading = file.ReadAtAsync(readback, (long)fileOffset, token).AsTask();
            await CheckReadAsync(0, window, credits.IoCredits);
            await CheckReadAsync(window, 3, 1);
            Assert.True(await reading == contents.Length && readback.AsSpan().SequenceEqual(contents), "read count and data");

            var closing = file.CloseAsync(token);
            var (closeHeader, closePacket) = await ReceiveSignedAsync(CmdClose, tree: treeId);
            var close = new CloseRequest();
            close.Parse(closePacket);
            Assert.True(close.FileId.Equals(fileId), "CLOSE file ID");
            await RespondAsync(closeHeader, new CloseResponse().Append, signer: signer);
            await closing;
            var unmounting = share.UnmountAsync(token);
            var (disconnect, _) = await ReceiveSignedAsync(CmdTreeDisconnect, tree: treeId);
            await RespondAsync(disconnect, new TreeDisconnectResponse().Append, signer: signer);
            await unmounting;

            async Task CheckWriteAsync(int offset, int length, ushort charge)
            {
                var (header, packet) = await ReceiveSignedAsync(CmdWrite, charge, charge, treeId);
                var write = new WriteRequest();
                write.Parse(packet);
                Assert.True(write.FileId.Equals(fileId) && write.Offset == fileOffset + (uint)offset && write.Length == length &&
                    write.Data.Span.SequenceEqual(contents.AsSpan(offset, length)), "WRITE offset, length, handle and data");
                await RespondAsync(header, writer => WireResponses.WriteResponseAppend(writer, (uint)length),
                    signer: signer, grant: charge);
            }

            async Task CheckReadAsync(int offset, int length, ushort charge)
            {
                var (header, packet) = await ReceiveSignedAsync(CmdRead, charge, charge, treeId);
                var read = new ReadRequest();
                read.Parse(packet);
                Assert.True(read.FileId.Equals(fileId) && read.Offset == fileOffset + (uint)offset && read.Length == length &&
                    BinaryPrimitives.ReadUInt32LittleEndian(packet.AsSpan(HeaderSize + 32)) == 1,
                    "READ offset, length, handle and minimum count");
                await RespondAsync(header, writer => WireResponses.ReadResponseAppend(writer, contents.AsSpan(offset, length)),
                    signer: signer, grant: charge);
            }
        }

        async Task CheckReadFileResultsAsync()
        {
            const uint treeId = 17;
            const ulong advertisedSize = 2 * bytesPerCredit + 4;
            var fileId = new WireId([1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
            var mounting = session.MountAsync(@"\\fixture\share", token);
            var (tree, _) = await ReceiveSignedAsync(CmdTreeConnect);
            await RespondAsync(tree, new TreeConnectResponse { ShareType = ShareTypeDisk }.Append,
                signer: signer, tree: treeId);
            var share = await mounting;
            byte[] prefix = [0, 1, 2];
            var chunk = new byte[bytesPerCredit];
            SmbReadFileResult firstPartial = default;

            foreach (var rooted in new[] { false, true })
            {
                var path = rooted ? @"parent\nested\remote.bin" : "remote.bin";
                var missing = await RunReadAsync(0, StatusObjectNameNotFound, 0);
                Assert.True(missing.Data is null && missing.Error is { Operation: "open", Path: var missingPath,
                    InnerException: FileNotFoundException { InnerException: SmbResponseException
                        { Status: StatusObjectNameNotFound } } } && missingPath == path, "missing file returns null and an open error");

                var empty = await RunReadAsync(0, 0, 0, (0, 512, StatusEndOfFile, []));
                Assert.True(empty.Data is { Length: 0 } && empty.Error is null, "empty file returns a non-null array");

                var firstError = await RunReadAsync(0, 0, 0, (0, 512, StatusAccessDenied, []));
                CheckReadError(firstError, []);

                var firstWindow = await RunReadAsync(advertisedSize, 0, 0,
                    (0, bytesPerCredit, 0, chunk), (bytesPerCredit, bytesPerCredit, StatusAccessDenied, []));
                CheckReadError(firstWindow, []);

                var partial = await RunReadAsync(advertisedSize, 0, StatusInvalidHandle,
                    (0, bytesPerCredit, 0, prefix), (3, bytesPerCredit, 0, chunk),
                    (3 + bytesPerCredit, bytesPerCredit, StatusAccessDenied, []));
                CheckReadError(partial, prefix);
                if (rooted)
                    Assert.True(firstPartial.Data is [42, 1, 2] && !ReferenceEquals(firstPartial.Error, partial.Error),
                        "a later read owns its data and error independently");
                else
                {
                    firstPartial = partial;
                    firstPartial.Data![0] = 42;
                }

                void CheckReadError(SmbReadFileResult result, byte[] expectedData) =>
                    Assert.True(result.Data is not null && result.Data.AsSpan().SequenceEqual(expectedData) &&
                        result.Error is { Operation: "read", Path: var errorPath,
                            InnerException: UnauthorizedAccessException { InnerException: SmbResponseException
                                { Status: StatusAccessDenied } } } && errorPath == path, "completed windows and original read error");

                async Task<SmbReadFileResult> RunReadAsync(ulong size, uint openStatus, uint closeStatus,
                    params (ulong Offset, uint Length, uint Status, byte[] Data)[] reads)
                {
                    var reading = rooted
                        ? share.DirFS("./parent/nested").ReadFileWithResultAsync("./remote.bin", token)
                        : share.ReadFileWithResultAsync("./remote.bin", token);
                    var (openHeader, openPacket) = await ReceiveSignedAsync(CmdCreate, tree: treeId);
                    var open = new CreateRequest();
                    open.Parse(openPacket);
                    Assert.True(Encoding.Unicode.GetString(open.Name.Span) == path && open.CreateDisposition == FileOpen,
                        "whole-file CREATE path and disposition");
                    if (openStatus != 0)
                    {
                        await RespondAsync(openHeader, EmptyError, openStatus, signer: signer);
                        return await reading;
                    }
                    await RespondAsync(openHeader, new CreateResponse { FileId = fileId, EndOfFile = size }.Append, signer: signer);

                    foreach (var (offset, length, status, data) in reads)
                    {
                        var (header, packet) = await ReceiveSignedAsync(CmdRead, tree: treeId);
                        var read = new ReadRequest();
                        read.Parse(packet);
                        Assert.True(read.FileId.Equals(fileId) && read.Offset == offset && read.Length == length,
                            $"whole-file READ offset {offset}, length {length}, and handle");
                        Action<ArrayBufferWriter<byte>> response = status == 0
                            ? writer => WireResponses.ReadResponseAppend(writer, data)
                            : EmptyError;
                        await RespondAsync(header, response, status, signer: signer);
                    }

                    var (closeHeader, closePacket) = await ReceiveSignedAsync(CmdClose, tree: treeId);
                    var close = new CloseRequest();
                    close.Parse(closePacket);
                    Assert.True(close.FileId.Equals(fileId), "whole-file CLOSE handle");
                    await RespondAsync(closeHeader, closeStatus == 0 ? new CloseResponse().Append : EmptyError, closeStatus,
                        signer: signer);
                    return await reading;
                }
            }

            using var canceled = new CancellationTokenSource();
            canceled.Cancel();
            var canceledOpen = await share.WithContext(canceled.Token).ReadFileWithResultAsync("remote.bin");
            Assert.True(canceledOpen.Data is null && canceledOpen.Error is { Operation: "open", InnerException:
                OperationCanceledException shareError } && shareError.CancellationToken == canceled.Token,
                "a canceled share returns the opening error and its token");
            try
            {
                await share.ReadFileWithResultAsync("remote.bin", canceled.Token);
                throw new InvalidOperationException("per-call cancellation should throw");
            }
            catch (SmbPathException error) when (error is { Operation: "open", InnerException:
                OperationCanceledException callError } && callError.CancellationToken == canceled.Token)
            {
            }

            var unmounting = share.UnmountAsync(token);
            var (disconnect, _) = await ReceiveSignedAsync(CmdTreeDisconnect, tree: treeId);
            await RespondAsync(disconnect, new TreeDisconnectResponse().Append, signer: signer);
            await unmounting;
        }

        async Task<ushort> CheckFileCreditsAsync(CreditScenario fileScenario)
        {
            const uint treeId = 17;
            const ulong asyncId = 23;
            const int largeRead = 3 * bytesPerCredit;
            var fileId = new WireId([1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
            var mounting = session.MountAsync(@"\\fixture\share", token);
            var (tree, _) = await ReceiveSignedAsync(CmdTreeConnect);
            await RespondAsync(tree, new TreeConnectResponse { ShareType = ShareTypeDisk }.Append,
                signer: signer, grant: 0, tree: treeId);
            var share = await mounting;
            var creating = share.CreateAsync("credits.bin", token);
            var (create, _) = await ReceiveSignedAsync(CmdCreate, requested: 2, tree: treeId);
            await RespondAsync(create, new CreateResponse { FileId = fileId }.Append, signer: signer, grant: 2);
            var file = await creating;

            ushort closeRequest;
            if (fileScenario == CreditScenario.Pending)
            {
                var firstData = new byte[largeRead];
                var firstRead = file.ReadAtAsync(firstData, 0, token).AsTask();
                var firstHeader = await ReceiveReadAsync(0, 2 * bytesPerCredit, requested: 2, charge: 2);
                await RespondAsync(firstHeader, EmptyError, StatusPending, signer: signer, grant: 1, asyncId: asyncId);

                var secondData = new byte[1];
                var secondRead = file.ReadAtAsync(secondData, 7, token).AsTask();
                var secondHeader = await ReceiveReadAsync(7, 1, requested: 2, charge: 1);
                Assert.True(!firstRead.IsCompleted, "STATUS_PENDING keeps the first READ outstanding");
                await ReplyReadAsync(firstHeader, 0x41, grant: 1, replyAsyncId: asyncId);
                Assert.True(await firstRead == 1 && firstData[0] == 0x41, "async READ result");

                var thirdData = new byte[1];
                var thirdRead = file.ReadAtAsync(thirdData, 8, token).AsTask();
                var thirdHeader = await ReceiveReadAsync(8, 1, requested: 2, charge: 1);
                await ReplyReadAsync(thirdHeader, 0x43, grant: 5);
                Assert.True(await thirdRead == 1 && thirdData[0] == 0x43 && !secondRead.IsCompleted,
                    "out-of-order READ result");
                await ReplyReadAsync(secondHeader, 0x42, grant: 0);
                Assert.True(await secondRead == 1 && secondData[0] == 0x42, "concurrent READ result");
                closeRequest = 3;
            }
            else
            {
                var opening = share.OpenAsync("missing.bin", token);
                var (missing, missingPacket) = await ReceiveSignedAsync(CmdCreate, tree: treeId);
                var open = new CreateRequest();
                open.Parse(missingPacket);
                Assert.True(Encoding.Unicode.GetString(open.Name.Span) == "missing.bin", "missing CREATE path");
                await RespondAsync(missing, EmptyError, StatusObjectNameNotFound, signer: signer, grant: 0);
                try
                {
                    await opening;
                    throw new InvalidOperationException("Opening a missing file should fail.");
                }
                catch (SmbPathException error) when (error.InnerException is FileNotFoundException
                    { InnerException: SmbResponseException { Status: StatusObjectNameNotFound } })
                {
                }

                var data = new byte[largeRead];
                var reading = file.ReadAtWithResultAsync(data, 0, token).AsTask();
                var eof = await ReceiveReadAsync(0, 2 * bytesPerCredit, requested: 3, charge: 2);
                await RespondAsync(eof, EmptyError, StatusEndOfFile, signer: signer, grant: 0);
                Assert.True(await reading is { BytesRead: 0, Error: EndOfStreamException }, "READ EOF result");

                var writing = file.WriteAtWithResultAsync(data, 7, token).AsTask();
                var (denied, writePacket) = await ReceiveSignedAsync(CmdWrite, requested: 5, charge: 2, tree: treeId);
                var write = new WriteRequest();
                write.Parse(writePacket);
                Assert.True(write.FileId.Equals(fileId) && write.Offset == 7 && write.Length == 2 * bytesPerCredit,
                    "WRITE uses the refunded READ loan");
                await RespondAsync(denied, EmptyError, StatusAccessDenied, signer: signer, grant: 1);
                Assert.True(await writing is { BytesWritten: -1, Error: SmbPathException { InnerException: UnauthorizedAccessException
                    { InnerException: SmbResponseException { Status: StatusAccessDenied } } } }, "denied WRITE result");

                var recovered = file.ReadAtAsync(data, 8, token).AsTask();
                var recoveredHeader = await ReceiveReadAsync(8, 2 * bytesPerCredit, requested: 6, charge: 2);
                await ReplyReadAsync(recoveredHeader, 0x44, grant: 0);
                Assert.True(await recovered == 1 && data[0] == 0x44, "READ after the denied WRITE");
                await CheckEmptyBalanceAsync(share);
                closeRequest = 7;
            }

            var closing = file.CloseAsync(token);
            var (close, _) = await ReceiveSignedAsync(CmdClose, closeRequest, tree: treeId);
            await RespondAsync(close, new CloseResponse().Append, signer: signer, grant: 0);
            await closing;
            var unmounting = share.UnmountAsync(token);
            var (disconnect, _) = await ReceiveSignedAsync(CmdTreeDisconnect, (ushort)(closeRequest + 1), tree: treeId);
            await RespondAsync(disconnect, new TreeDisconnectResponse().Append, signer: signer, grant: 0);
            await unmounting;
            return (ushort)(closeRequest + 2);

            async Task<Header> ReceiveReadAsync(ulong offset, uint length, ushort requested, ushort charge)
            {
                var (header, packet) = await ReceiveSignedAsync(CmdRead, requested, charge, treeId);
                var read = new ReadRequest();
                read.Parse(packet);
                Assert.True(read.FileId.Equals(fileId) && read.Offset == offset && read.Length == length,
                    $"READ offset {offset}, length {length}, and handle");
                return header;
            }

            Task ReplyReadAsync(Header header, byte data, ushort grant, ulong replyAsyncId = 0) =>
                RespondAsync(header, writer => WireResponses.ReadResponseAppend(writer, [data]), signer: signer,
                    grant: grant, asyncId: replyAsyncId);
        }

        async Task CheckEmptyBalanceAsync(SmbShare share)
        {
            using var stop = new CancellationTokenSource();
            var waiting = share.CreateAsync("blocked.bin", stop.Token);
            Assert.True(!waiting.IsCompleted, "CREATE should wait on the empty credit balance");
            stop.Cancel();
            try
            {
                await waiting.WaitAsync(token);
            }
            catch (SmbPathException error) when (error.InnerException is SmbContextException context &&
                context.CancellationToken == stop.Token && !context.IsTimeout)
            {
                return;
            }
            throw new InvalidOperationException("Expected cancellation while waiting for a credit.");
        }

        async Task<(Header Header, byte[] Packet)> ReceiveSignedAsync(ushort command, ushort requested = 1,
            ushort charge = 1, uint tree = 0)
        {
            var (header, packet) = await ReceiveAsync(transport, command, token);
            CheckHeader(header, requested, charge);
            Assert.True(header.SessionId == sessionId && header.TreeId == tree, $"session and tree ID for command {command}");
            Assert.True((header.Flags & FlagSigned) != 0 && signer.Verify(packet), $"signed request for command {command}");
            return (header, packet);
        }

        void CheckHeader(Header header, ushort request, ushort charge = 1)
        {
            Assert.True(header.MessageId == nextMessageId, $"message ID ({header.MessageId}) for command {header.Command}");
            Assert.True(header.CreditCharge == charge && header.Credit == request,
                $"command {header.Command}: credit charge {header.CreditCharge}, credit request {header.Credit}, expected {charge} and {request}");
            nextMessageId += charge;
        }

        async Task RespondAsync(Header sent, Action<ArrayBufferWriter<byte>> append, uint status = 0,
            ulong? session = null, SmbSigner? signer = null, ushort grant = 1, uint? tree = null, ulong asyncId = 0)
        {
            var header = Header.Create(sent.Command);
            header.Flags = FlagServerToRedir | (asyncId == 0 ? 0 : FlagAsyncCommand);
            header.MessageId = sent.MessageId;
            header.Credit = grant;
            header.Status = status;
            header.SessionId = session ?? sent.SessionId;
            header.TreeId = tree ?? sent.TreeId;
            header.AsyncId = asyncId;
            if (scenario is CreditScenario.Pending or CreditScenario.FileErrors && sent.Command >= CmdLogoff)
                header.CreditCharge = sent.CreditCharge;
            var writer = new ArrayBufferWriter<byte>();
            header.Append(writer);
            append(writer);
            var reply = writer.WrittenSpan.ToArray();
            signer?.SignClient(reply);
            if (corruptSignature && signer is not null)
                reply[48] ^= 1;
            await transport.WriteMessageAsync(reply, token);
        }
    }

    private static void EmptyError(ArrayBufferWriter<byte> writer)
    {
        new ErrorResponse().Append(writer);
        writer.GetSpan(1)[0] = 0;
        writer.Advance(1);
    }

    private static async Task<Socket> OpenSocketAsync(TcpListener listener, CancellationToken token)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(listener.LocalEndpoint, token);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static int Port(TcpListener listener) => ((IPEndPoint)listener.LocalEndpoint).Port;

    private static async Task<(Header Header, byte[] Packet)> ReceiveAsync(DirectTcpConnection transport, ushort command,
        CancellationToken token)
    {
        using var frame = await transport.ReadMessageAsync(token) ?? throw new EndOfStreamException();
        var packet = frame.GetPayloadMemory().ToArray();
        var header = new Header();
        header.Parse(packet);
        Assert.True(header.Command == command, $"expected command {command}, received {header.Command}");
        return (header, packet);
    }

    private sealed record ExpectedDial
    {
        public SmbDialect Dialect { get; init; }
        public bool SigningRequired { get; init; }
        public Guid ClientGuid { get; init; }
        public string User { get; init; }
        public string Password { get; init; }
        public CreditTrace Credits { get; init; }

        public ExpectedDial(
            SmbDialect dialect,
            bool signingRequired,
            Guid clientGuid,
            string user,
            string password,
            CreditTrace credits)
        {
            Dialect = dialect;
            SigningRequired = signingRequired;
            ClientGuid = clientGuid;
            User = user;
            Password = password;
            Credits = credits;
        }
    }

    private sealed record CreditTrace
    {
        public ushort InitialRequest { get; init; }
        public ushort FinalRequest { get; init; }
        public ushort FirstOperationRequest { get; init; }
        public ushort[] NegotiateGrants { get; init; }
        public ushort ChallengeGrant { get; init; }
        public ushort FinalGrant { get; init; }
        public ushort IoCredits { get; init; }

        public CreditTrace(
            ushort initialRequest,
            ushort finalRequest,
            ushort firstOperationRequest,
            ushort[] negotiateGrants,
            ushort challengeGrant = 1,
            ushort finalGrant = 1,
            ushort ioCredits = 0)
        {
            InitialRequest = initialRequest;
            FinalRequest = finalRequest;
            FirstOperationRequest = firstOperationRequest;
            NegotiateGrants = negotiateGrants;
            ChallengeGrant = challengeGrant;
            FinalGrant = finalGrant;
            IoCredits = ioCredits;
        }
    }

    private enum CreditScenario { Startup, Lifecycle, Pending, FileErrors, ReadFileResults }
}
