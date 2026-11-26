using Smb.Client;
using Smb.Wire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestMkdirCloseCancellationAsync(CancellationToken guard)
    {
        (string path, bool recursive, uint[] errors, string errorPath)[] cases =
        [
            ("top/leaf", false, [], @"top\leaf"),
            ("top/leaf", true, [], "top"),
            ("leaf", true, [StatusObjectNameNotFound], "leaf"),
            ("leaf", true, [StatusObjectNameNotFound, StatusObjectNameCollision], "leaf")
        ];
        foreach (var (path, recursive, errors, errorPath) in cases)
        {
            await using Peer peer = await Peer.CreateAsync(guard);
            SmbShare share = await peer.MountAsync(guard);
            using var cancellation = new CancellationTokenSource();
            SmbShare view = share.WithContext(cancellation.Token);
            string input = "././" + path;
            Task operation = recursive ? view.CreateDirectoryAllAsync(input) : view.CreateDirectoryAsync(input);
            foreach (uint status in errors)
                await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, guard), status, guard);
            await peer.RespondCreateAsync(guard, attributes: FileAttributes.Directory, expectedPath: path.Replace('/', '\\'));
            Message close = await peer.ReceiveAsync(CmdClose, guard);
            cancellation.Cancel();
            try
            {
                await operation.WaitAsync(guard);
                throw new InvalidOperationException($"Directory creation for '{path}' succeeded after cancellation.");
            }
            catch (SmbPathException error) when (error.Operation == "mkdir" && error.Path == errorPath)
            {
                bool expected = errors.Contains(StatusObjectNameCollision)
                    ? error.InnerException is SmbAlreadyExistsException
                    : error.InnerException is SmbContextException cause && cause.CancellationToken == cancellation.Token;
                if (!expected)
                    throw new InvalidOperationException($"Unexpected directory creation error for '{path}'.", error);
            }
            await peer.RespondAsync(close, Peer.EncodeBody(new CloseResponse().Append), guard);
        }

        // A token supplied only to the call still permits cleanup to finish on the share.
        await using Peer ordinaryPeer = await Peer.CreateAsync(guard);
        SmbShare ordinaryShare = await ordinaryPeer.MountAsync(guard);
        using var perCall = new CancellationTokenSource();
        Task mkdir = ordinaryShare.CreateDirectoryAsync("leaf", cancellationToken: perCall.Token);
        await ordinaryPeer.RespondCreateAsync(guard, attributes: FileAttributes.Directory, expectedPath: "leaf");
        Message pending = await ordinaryPeer.ReceiveAsync(CmdClose, guard);
        perCall.Cancel();
        await ordinaryPeer.RespondAsync(pending, Peer.EncodeBody(new CloseResponse().Append), guard);
        await mkdir.WaitAsync(guard);
    }
}
