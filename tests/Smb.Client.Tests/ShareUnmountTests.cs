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
        throw new InvalidOperationException($"Expected TREE_DISCONNECT to fail with {typeof(T).Name}.");
    }
}
