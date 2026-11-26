using Smb.Client;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestExplicitUnmountAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        var canceled = new CancellationToken(canceled: true);
        SmbShare canceledView = share.WithContext(canceled);
        await ExpectContextAsync(canceledView.UnmountAsync(), timeout: false);
        await peer.ExpectNoMessageAsync();

        Task unmount = share.UnmountAsync();
        await ReplyAsync();
        await unmount;

        unmount = share.UnmountAsync();
        if (unmount.IsCompleted)
            throw new InvalidOperationException("Repeated unmount must wait for the peer's reply.");
        Message request = await peer.ReceiveDisconnectAsync(token);
        await peer.RespondAsync(request, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await unmount;

        unmount = share.UnmountAsync();
        await ReplyAsync(StatusNetworkNameDeleted);
        await ExpectUnmountErrorAsync<SmbResponseException>(unmount, error => error.Status == StatusNetworkNameDeleted);

        await ExpectContextAsync(canceledView.UnmountAsync(), timeout: false);
        await ExpectContextAsync(share.UnmountAsync(canceled), timeout: false);
        var clock = new DeadlineClock();
        using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), timeProvider: clock);
        clock.Advance(TimeSpan.FromSeconds(1));
        await ExpectContextAsync(share.WithDeadline(deadline).UnmountAsync(), timeout: true);
        await peer.ExpectNoMessageAsync();

        SmbShare view = share.WithDeadline(deadline).WithContext(token);
        unmount = view.UnmountAsync();
        request = await peer.ReceiveDisconnectAsync(token);
        byte[] malformed = ClientResponseWire.EncodeEmpty(CmdTreeDisconnect);
        Put16(malformed.Body(), 3);
        await peer.RespondAsync(request, malformed, token);
        await ExpectUnmountErrorAsync<SmbInvalidResponseException>(unmount,
            error => error.RawMessage == "broken tree disconnect response format");

        using var inFlight = new CancellationTokenSource();
        unmount = share.WithContext(inFlight.Token).UnmountAsync();
        request = await peer.ReceiveDisconnectAsync(token);
        inFlight.Cancel();
        await ExpectContextAsync(unmount, timeout: false);
        await peer.RespondAsync(request, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);

        unmount = view.UnmountAsync();
        await ReplyAsync(StatusNetworkNameDeleted);
        await ExpectUnmountErrorAsync<SmbResponseException>(unmount, error => error.Status == StatusNetworkNameDeleted);

        await canceledView.DisposeAsync();
        await view.DisposeAsync();
        await share.DisposeAsync();
        await peer.ExpectNoMessageAsync();

        async Task ReplyAsync(uint status = StatusSuccess)
        {
            Message disconnect = await peer.ReceiveDisconnectAsync(token);
            if (status == StatusSuccess)
                await peer.RespondAsync(disconnect, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
            else
                await peer.RespondErrorAsync(disconnect, status, token);
        }
    }

    private static async Task TestShareOperationsAfterUnmountAsync(CancellationToken token)
    {
        const string fileName = "remote.bin";
        const string directoryName = "entries";
        await using Peer peer = await Peer.CreateAsync(token);
        SmbSession session = await peer.EstablishSessionAsync(token);
        SmbShare share = await peer.CompleteMountAsync(session.MountAsync("fixture", token), token);
        SmbShare view = share.WithContext(token);
        Task<SmbFile> opening = view.OpenFileAsync(fileName, FileMode.Open, FileAccess.ReadWrite);
        await peer.RespondCreateAsync(token, expectedPath: fileName);
        SmbFile file = await opening;
        using var directoryContext = new CancellationTokenSource();
        opening = share.WithContext(directoryContext.Token).OpenAsync(directoryName, token);
        await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: directoryName);
        SmbFile directory = await opening;

        Task unmount = view.UnmountAsync();
        Message disconnect = await peer.ReceiveDisconnectAsync(token);
        await peer.RespondAsync(disconnect, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await unmount;

        var canceled = new CancellationToken(canceled: true);
        SmbShare canceledView = share.WithContext(canceled);
        await ExpectUnmountErrorAsync<SmbPathException>(canceledView.OpenAsync(@"\absolute"),
            error => error.Operation == "open" && error.Path == @"\absolute" && error.InnerException is ArgumentException);
        await ExpectContextAsync(canceledView.OpenAsync(fileName), timeout: false, "open");
        await ExpectContextAsync(view.ReadDirectoryAsync(directoryName, canceled), timeout: false, "open", directoryName);
        var clock = new DeadlineClock();
        using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), timeProvider: clock);
        clock.Advance(TimeSpan.FromSeconds(1));
        await ExpectContextAsync(view.WithDeadline(deadline).CreateDirectoryAsync(directoryName),
            timeout: true, "mkdir", directoryName);
        await peer.ExpectNoMessageAsync();

        Task open = share.OpenAsync("./remote.bin", token);
        Message request = await ReceiveCreateAsync(fileName, FileOpen);
        await peer.RespondAsync(request, ClientErrorWire.EncodeError(null), token,
            status: StatusNetworkNameDeleted, sessionId: disconnect.Header.SessionId + 1);
        await peer.RespondErrorAsync(request, StatusInvalidParameter, token);
        await ExpectPathStatusAsync(open, "open", fileName, StatusInvalidParameter);

        Task mkdir = canceledView.WithContext(token).CreateDirectoryAsync(directoryName);
        request = await ReceiveCreateAsync(directoryName, FileCreate);
        if (ClientRequestWire.DecodeCreate(request.Body).CreateOptions != FileDirectoryFile)
            throw new InvalidOperationException("Expected directory-only CREATE options.");
        await peer.RespondErrorAsync(request, StatusInvalidParameter, token);
        await ExpectPathStatusAsync(mkdir, "mkdir", directoryName, StatusInvalidParameter);

        Task<SmbFileStat> stat = view.StatAsync(fileName);
        request = await ReceiveCreateAsync(fileName, FileOpen);
        await peer.RespondCreateAsync(request, token);
        await peer.RespondCloseAsync(token);
        if ((await stat).Size != 3)
            throw new InvalidOperationException("Expected metadata from the peer that accepted a CREATE after unmount.");

        byte[] buffer = new byte[1];
        Task<int> read = file.ReadAtAsync(buffer, 0, token).AsTask();
        request = await peer.ReceiveReadAsync(0, 1, token);
        CheckTree(request);
        await peer.RespondReadAsync(request, [42], token);
        if (await read != 1 || buffer[0] != 42)
            throw new InvalidOperationException("Expected data from the existing file handle.");

        Task list = directory.ReadDirectoryNamesAsync(1, token);
        request = await peer.ReceiveAsync(CmdQueryDirectory, token);
        CheckTree(request);
        var query = new Smb.Wire.QueryDirectoryRequest();
        query.Parse(request.Packet);
        if (!query.FileId.Equals(Peer.FileId))
            throw new InvalidOperationException("The directory query lost the original file ID.");
        await peer.RespondErrorAsync(request, StatusNetworkNameDeleted, token);
        await ExpectPathStatusAsync(list, "readdir", directoryName, StatusNetworkNameDeleted);
        directoryContext.Cancel();
        await ExpectContextAsync(directory.ReadDirectoryNamesAsync(1, token), timeout: false, "readdir", directoryName);

        using var inFlight = new CancellationTokenSource();
        read = file.ReadAtAsync(buffer, 0, inFlight.Token).AsTask();
        request = await peer.ReceiveReadAsync(0, 1, token);
        CheckTree(request);
        Task next = view.ReadDirectoryAsync(directoryName);
        await peer.ExpectNoMessageAsync();
        inFlight.Cancel();
        await ExpectContextAsync(read, timeout: false, "read");
        await peer.RespondReadAsync(request, [99], token);
        request = await ReceiveCreateAsync(directoryName, FileOpen);
        await peer.RespondErrorAsync(request, StatusNetworkNameDeleted, token);
        await ExpectPathStatusAsync(next, "open", directoryName, StatusNetworkNameDeleted);
        if (buffer[0] != 42)
            throw new InvalidOperationException("A late READ reply changed the canceled caller's buffer.");

        Task dispose = file.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(token);
        await dispose;
        await ExpectUnmountErrorAsync<ObjectDisposedException>(file.ReadAtAsync(buffer, 0, token).AsTask(), _ => true);
        dispose = directory.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(token);
        await dispose;

        await canceledView.DisposeAsync();
        await share.DisposeAsync();
        await ExpectPathStatusAsync(view.OpenAsync(fileName), "open", fileName, StatusNetworkNameDeleted);
        await peer.ExpectNoMessageAsync();

        share = await peer.CompleteMountAsync(session.MountAsync("fixture", token), token);
        unmount = share.UnmountAsync(token);
        request = await peer.ReceiveDisconnectAsync(token);
        await peer.RespondAsync(request, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await unmount;
        await session.DisposeAsync();
        await ExpectUnmountErrorAsync<SmbPathException>(share.OpenAsync(fileName),
            error => error.Operation == "open" && error.Path == fileName && error.InnerException is SmbTransportException);

        async Task<Message> ReceiveCreateAsync(string name, uint disposition)
        {
            Message message = await peer.ReceiveAsync(CmdCreate, token);
            CheckTree(message);
            ClientCreateRequest fields = ClientRequestWire.DecodeCreate(message.Body);
            if (fields.Name != name || fields.CreateDisposition != disposition)
                throw new InvalidOperationException($"Expected CREATE for '{name}' with disposition {disposition}.");
            return message;
        }

        void CheckTree(Message message)
        {
            if (message.Header.SessionId != disconnect.Header.SessionId || message.Header.TreeId != disconnect.Header.TreeId)
                throw new InvalidOperationException("Expected the original session and tree IDs after unmount.");
        }

        static Task ExpectPathStatusAsync(Task operation, string name, string path, uint status) =>
            ExpectUnmountErrorAsync<SmbPathException>(operation, error => error.Operation == name && error.Path == path &&
                error.InnerException is SmbResponseException cause && cause.Status == status);
    }

    private static async Task TestUnmountCancellationAndDisposalAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbSession session = await peer.EstablishSessionAsync(token);
        SmbShare share = await peer.CompleteMountAsync(session.MountAsync("fixture", token), token);
        using var context = new CancellationTokenSource();
        SmbShare view = share.WithContext(context.Token);

        Task unmount = share.UnmountAsync();
        Message request = await peer.ReceiveDisconnectAsync(token);
        await peer.RespondErrorAsync(request, StatusAccessDenied, token);
        await ExpectUnmountErrorAsync<UnauthorizedAccessException>(unmount,
            error => error.InnerException is SmbResponseException { Status: StatusAccessDenied });

        unmount = view.UnmountAsync();
        request = await peer.ReceiveDisconnectAsync(token);
        context.Cancel();
        await ExpectContextAsync(unmount, timeout: false);
        await peer.RespondAsync(request, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);

        // Disposal can retry cleanup after failed or canceled explicit requests.
        Task dispose = view.DisposeAsync().AsTask();
        request = await peer.ReceiveDisconnectAsync(token);
        Task duplicate = share.DisposeAsync().AsTask();
        if (dispose.IsCompleted || duplicate.IsCompleted)
            throw new InvalidOperationException("Concurrent disposal must wait for TREE_DISCONNECT to complete.");
        await peer.RespondAsync(request, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await Task.WhenAll(dispose, duplicate);
        await view.DisposeAsync();
        await peer.ExpectNoMessageAsync();

        // A disposal already waiting on a successful explicit call shares its cleanup.
        share = await peer.CompleteMountAsync(session.MountAsync("fixture", token), token);
        unmount = share.UnmountAsync(token);
        request = await peer.ReceiveDisconnectAsync(token);
        dispose = share.DisposeAsync().AsTask();
        if (dispose.IsCompleted)
            throw new InvalidOperationException("Disposal must wait for the explicit TREE_DISCONNECT reply.");
        await peer.RespondAsync(request, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await Task.WhenAll(unmount, dispose);
        await peer.ExpectNoMessageAsync();
    }

    private static async Task ExpectUnmountErrorAsync<T>(Task attempt, Func<T, bool> matches) where T : Exception
    {
        try
        {
            await attempt;
        }
        catch (T error) when (matches(error))
        {
            return;
        }
        throw new InvalidOperationException($"Expected {typeof(T).Name} from the SMB operation.");
    }
}
