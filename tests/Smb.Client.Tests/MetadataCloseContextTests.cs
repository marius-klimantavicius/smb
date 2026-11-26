using Smb.Client;
using Smb.Wire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestMetadataCloseContextAsync(CancellationToken guard)
    {
        await using Peer peer = await Peer.CreateAsync(guard);
        SmbShare share = await peer.MountAsync(guard);
        const string path = "remote.bin";
        foreach (string operation in new[] { "stat", "lstat", "truncate", "truncate-error", "chtimes", "symlink", "symlink-error" })
        {
            using var cancellation = new CancellationTokenSource();
            SmbShare view = share.WithContext(cancellation.Token);
            Task pending = operation switch
            {
                "stat" => view.StatAsync(path),
                "lstat" => view.LstatAsync(path),
                "truncate" or "truncate-error" => view.TruncateAsync(path, 4),
                "symlink" or "symlink-error" => view.CreateSymbolicLinkAsync("target", path),
                _ => view.SetTimesAsync(path, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch)
            };
            await peer.RespondCreateAsync(guard, expectedPath: path);
            if (operation.StartsWith("symlink", StringComparison.Ordinal))
            {
                Message ioctl = await peer.ReceiveAsync(CmdIoctl, guard);
                if (operation == "symlink-error")
                {
                    await peer.RespondErrorAsync(ioctl, StatusAccessDenied, guard);
                    await peer.RespondAsync(await peer.ReceiveAsync(CmdSetInfo, guard),
                        ClientResponseWire.EncodeEmpty(CmdSetInfo), guard);
                }
                else
                {
                    var fields = ClientRequestWire.DecodeIoctl(ioctl.Body);
                    await peer.RespondAsync(ioctl, ClientResponseWire.EncodeIoctl(fields.ControlCode,
                        fields.FileId, fields.Flags, null, null), guard);
                }
            }
            if (operation is "truncate" or "truncate-error" or "chtimes")
            {
                Message set = await peer.ReceiveAsync(CmdSetInfo, guard);
                if (operation == "truncate-error")
                    await peer.RespondErrorAsync(set, StatusAccessDenied, guard);
                else
                    await peer.RespondAsync(set, ClientResponseWire.EncodeEmpty(CmdSetInfo), guard);
            }
            Message close = await peer.ReceiveAsync(CmdClose, guard);
            var request = new CloseRequest();
            request.Parse(close.Packet);
            if (!request.FileId.Equals(Peer.FileId))
                throw new InvalidOperationException("Metadata operation closed a different file ID.");
            cancellation.Cancel();
            if (operation is "symlink-error" or "truncate-error")
                await ExpectPathErrorAsync(pending.WaitAsync(guard), operation.Split('-')[0], path, cause => cause is UnauthorizedAccessException);
            else
                await ExpectPathErrorAsync(pending.WaitAsync(guard), operation == "lstat" ? "stat" : operation, path,
                    cause => cause is SmbContextException error && error.CancellationToken == cancellation.Token);
            await peer.RespondAsync(close, Peer.EncodeBody(new CloseResponse().Append), guard);
        }

        // A call-specific cancellation can end the metadata request, but cleanup uses the share context.
        using var perCall = new CancellationTokenSource();
        Task<SmbFileStat> stat = share.StatAsync(path, perCall.Token);
        await peer.RespondCreateAsync(guard, expectedPath: path);
        Message finalClose = await peer.ReceiveAsync(CmdClose, guard);
        perCall.Cancel();
        await peer.RespondAsync(finalClose, Peer.EncodeBody(new CloseResponse().Append), guard);
        await stat.WaitAsync(guard);
    }
}
