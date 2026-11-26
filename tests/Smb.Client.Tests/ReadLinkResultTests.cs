using Smb.Client;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestReadLinkResultAsync(CancellationToken guard)
    {
        const string input = "./dir/link", path = @"dir\link", target = @"\\server\share\file";
        byte[] reparse = ClientFileWire.EncodeSymlink(@"\??\UNC\server\share\file", target, relative: false);
        await using Peer peer = await Peer.CreateAsync(guard);
        SmbSession session = await peer.EstablishSessionAsync(guard);
        SmbShare share = await peer.CompleteMountAsync(session.MountAsync("fixture", guard), guard);

        Task<SmbReadLinkResult> pending = share.ReadLinkWithResultAsync(input, guard);
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, guard), StatusObjectNameNotFound, guard);
        CheckError(await pending, error => error is FileNotFoundException);

        pending = share.ReadLinkWithResultAsync(input, guard);
        await ReplyWithTargetAsync();
        await peer.RespondCloseAsync(guard, StatusNetworkNameDeleted);
        CheckError(await pending, error => error is SmbResponseException { Status: StatusNetworkNameDeleted });

        pending = share.ReadLinkWithResultAsync(input, guard);
        await peer.RespondCreateAsync(guard, expectedPath: path);
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdIoctl, guard), StatusAccessDenied, guard);
        await peer.RespondCloseAsync(guard, StatusInvalidHandle);
        CheckError(await pending, error => error is UnauthorizedAccessException);

        using (var perCall = new CancellationTokenSource())
        {
            pending = share.ReadLinkWithResultAsync(input, perCall.Token);
            await ReplyWithTargetAsync();
            Message close = await peer.ReceiveAsync(CmdClose, guard);
            perCall.Cancel();
            if (pending.IsCompleted)
                throw new InvalidOperationException("Readlink must wait for CLOSE under the share context.");
            await peer.RespondCloseAsync(close, guard);
            if (await pending != new SmbReadLinkResult(target, null))
                throw new InvalidOperationException("Expected the decoded link target and no error after CLOSE.");
        }

        var canceled = new CancellationToken(canceled: true);
        await ExpectPathErrorAsync(share.ReadLinkWithResultAsync(input, canceled), "readlink", path,
            error => error is SmbContextException cause && cause.CancellationToken == canceled);
        CheckError(await share.WithContext(canceled).ReadLinkWithResultAsync(input),
            error => error is SmbContextException cause && cause.CancellationToken == canceled);

        Task dispose = share.DisposeAsync().AsTask();
        Message disconnect = await peer.ReceiveDisconnectAsync(guard);
        await peer.RespondAsync(disconnect, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), guard);
        await dispose;
        await ExpectPathErrorAsync(share.ReadLinkWithResultAsync(input, guard), "readlink", path,
            error => error is SmbResponseException { Status: StatusNetworkNameDeleted });
        await peer.ExpectNoMessageAsync();

        share = await peer.CompleteMountAsync(session.MountAsync("fixture", guard), guard);
        await session.DisposeAsync();
        await ExpectPathErrorAsync(share.ReadLinkWithResultAsync(input, guard), "readlink", path,
            error => error is SmbTransportException { InnerException: ObjectDisposedException });

        async Task ReplyWithTargetAsync()
        {
            await peer.RespondCreateAsync(guard, expectedPath: path);
            Message ioctl = await peer.ReceiveAsync(CmdIoctl, guard);
            var request = ClientRequestWire.DecodeIoctl(ioctl.Body);
            await peer.RespondAsync(ioctl,
                ClientResponseWire.EncodeIoctl(request.ControlCode, request.FileId, 0, null, reparse), guard);
        }

        static void CheckError(SmbReadLinkResult result, Func<Exception, bool> matches)
        {
            if (result.Target != string.Empty || result.Error is not { Operation: "readlink", Path: path } error ||
                !matches(error.InnerException!))
                throw new InvalidOperationException("Expected an empty target and the readlink path error.");
        }
    }
}
