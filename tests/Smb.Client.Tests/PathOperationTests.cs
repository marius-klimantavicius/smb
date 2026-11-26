using Smb.Client;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestPathOperationCancellationAsync(CancellationToken guard)
    {
        const string input = "./data/source", path = @"data\source";
        const string destination = "./data/moved", newPath = @"data\moved";
        await using Peer peer = await Peer.CreateAsync(guard);
        SmbShare share = await peer.MountAsync(guard);

        foreach (string operation in new[] { "rename", "readlink", "symlink", "truncate", "chtimes", "chmod", "statfs" })
        {
            foreach (bool cancelShare in new[] { true, false })
            {
                using var cancellation = new CancellationTokenSource();
                SmbShare view = cancelShare ? share.WithContext(cancellation.Token) : share;
                CancellationToken request = cancelShare ? default : cancellation.Token;
                Task pending = operation switch
                {
                    "rename" => view.RenameAsync(input, destination, request),
                    "readlink" => view.ReadLinkAsync(input, request),
                    "symlink" => view.CreateSymbolicLinkAsync("target", input, request),
                    "truncate" => view.TruncateAsync(input, 4, request),
                    "chtimes" => view.SetTimesAsync(input, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, request),
                    "chmod" => view.ChmodAsync(input, UnixFileMode.UserRead, request),
                    "statfs" => view.StatFileSystemAsync(input, request),
                    _ => throw new InvalidOperationException(operation)
                };
                await peer.RespondCreateAsync(guard, expectedPath: path);
                Message io = await peer.ReceiveAsync(operation switch
                {
                    "readlink" or "symlink" => CmdIoctl,
                    "chmod" or "statfs" => CmdQueryInfo,
                    _ => CmdSetInfo
                }, guard);
                cancellation.Cancel();

                if (cancelShare)
                {
                    await peer.ExpectNoMessageAsync();
                }
                else
                {
                    if (operation == "symlink")
                    {
                        Message rollback = await peer.ReceiveAsync(CmdSetInfo, guard);
                        ClientSetInfoRequest fields = ClientRequestWire.DecodeSetInfo(rollback.Body);
                        if (fields.FileInfoClass != FileDispositionInformation || fields.FileId != Peer.FileId ||
                            fields.Input.Span is not [1, 0, 0, 0])
                            throw new InvalidOperationException("Expected to mark the symlink placeholder for deletion.");
                        await peer.RespondAsync(rollback, ClientResponseWire.EncodeEmpty(CmdSetInfo), guard);
                    }
                    await peer.RespondCloseAsync(guard);
                }

                if (operation == "rename")
                {
                    try
                    {
                        await pending.WaitAsync(guard);
                        throw new InvalidOperationException("Expected a canceled rename.");
                    }
                    catch (SmbLinkException error) when (error.Operation == operation && error.OldPath == path &&
                        error.NewPath == newPath && error.InnerException is SmbContextException cause &&
                        cause.CancellationToken == cancellation.Token) { }
                }
                else
                {
                    await ExpectPathErrorAsync(pending.WaitAsync(guard), operation, path,
                        error => error is SmbContextException cause && cause.CancellationToken == cancellation.Token);
                }

                await peer.RespondErrorAsync(io, StatusAccessDenied, guard);
            }
        }

        Task disconnect = share.UnmountAsync(guard);
        Message tree = await peer.ReceiveDisconnectAsync(guard);
        await peer.RespondAsync(tree, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), guard);
        await disconnect;
    }
}
