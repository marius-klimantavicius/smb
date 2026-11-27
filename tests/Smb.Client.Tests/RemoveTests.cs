using System.Net.Sockets;
using Smb.Client;
using Smb.Transport;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestFileErrorPredicatesAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        foreach (var status in new[] { StatusObjectNameCollision, StatusObjectNameNotFound, StatusObjectPathNotFound,
                                        StatusAccessDenied, CannotDelete, StatusNoSuchFile })
        {
            Task open = share.OpenAsync("target", token);
            await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, token), status, token);
            try
            {
                await open;
                throw new InvalidOperationException($"Expected open failure for {status:x8}.");
            }
            catch (SmbPathException error)
            {
                var expected = (status == StatusObjectNameCollision, status is StatusObjectNameNotFound or StatusObjectPathNotFound,
                                status is StatusAccessDenied or CannotDelete);
                var cause = error.InnerException!;
                var link = new SmbLinkException("rename", "target", "other", cause);
                if (Classify(error) != expected || Classify(cause) != expected || Classify(link) != expected ||
                    Classify(new SmbTransportException(cause)) != default ||
                    Classify(new SmbPathException("open", "target", error)) != default)
                    throw new InvalidOperationException($"Wrong file error classification for {status:x8}.");
            }
        }

        static (bool Exists, bool Missing, bool Denied) Classify(Exception error) =>
            (SmbFileErrors.IsExist(error), SmbFileErrors.IsNotExist(error), SmbFileErrors.IsPermission(error));
    }

    private static async Task TestRemoveAllTransportErrorAsync(CancellationToken token)
    {
        var (socket, server) = await Peer.OpenPairAsync(token);
        var stream = new MissingSourceStream(socket);
        var client = new ClientConnection(new DirectTcpConnection(stream, DirectTcpRole.Client), 1);
        await using var peer = new Peer(client, server);
        var share = await peer.MountAsync(token);
        var removal = share.RemoveAllAsync("target", token);
        await peer.ReceiveAsync(CmdCreate, token);
        await peer.CloseTransportAsync();
        await ExpectPathErrorAsync(removal, "stat", "target", cause =>
            cause is SmbTransportException transport && ReferenceEquals(transport.Cause, stream.ReadError));
    }

    private static async Task TestRemoveAllCancellationAsync(CancellationToken guard)
    {
        await using var peer = await Peer.CreateAsync(guard);
        var share = await peer.MountAsync(guard);
        const string input = "./directory/file";
        const string path = "directory\\file";
        var clock = new DeadlineClock();
        using var expired = new SmbDeadline(clock.GetUtcNow(), timeProvider: clock);
        var canceled = new CancellationToken(canceled: true);
        await ExpectContextAsync(share.WithContext(canceled).RemoveAllAsync(input), false, "stat", path);
        await ExpectContextAsync(share.WithDeadline(expired).RemoveAllAsync(input), true, "stat", path);
        await ExpectContextAsync(share.RemoveAllAsync(input, canceled), false, "remove", path);
        await ExpectContextAsync(share.WithContext(canceled).RemoveAllAsync(input, canceled), false, "remove", path);
        await peer.ExpectNoMessageAsync();

        using var context = new CancellationTokenSource();
        var removal = share.WithContext(context.Token).RemoveAllAsync(input);
        await peer.ReceiveAsync(CmdCreate, guard);
        context.Cancel();
        await ExpectContextAsync(removal, false, "stat", path);
        await peer.ExpectNoMessageAsync();

        using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), timeProvider: clock);
        removal = share.WithDeadline(deadline).RemoveAllAsync(input, guard);
        await peer.RespondCreateAsync(guard, expectedPath: path);
        await peer.ReceiveAsync(CmdSetInfo, guard);
        clock.Advance(TimeSpan.FromSeconds(1));
        await peer.ExpectNoMessageAsync();
        await ExpectContextAsync(removal, true, "stat", path);

        using var request = new CancellationTokenSource();
        removal = share.RemoveAllAsync(input, request.Token);
        await peer.RespondCreateAsync(guard, expectedPath: path);
        await peer.ReceiveAsync(CmdSetInfo, guard);
        request.Cancel();
        await peer.RespondCloseAsync(guard);
        await ExpectContextAsync(removal, false, "remove", path);
        await peer.ExpectNoMessageAsync();

        const uint directoryNotEmpty = 0xC0000101;
        foreach (var cancelDuringRead in new[] { true, false })
        {
            using var directoryContext = new CancellationTokenSource();
            removal = share.WithContext(directoryContext.Token).RemoveAllAsync(input);
            await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, guard), directoryNotEmpty, guard);
            await peer.RespondCreateAsync(guard, attributes: FileAttributes.Directory);
            await peer.RespondCloseAsync(guard);
            await peer.RespondCreateAsync(guard, attributes: FileAttributes.Directory);
            var read = await peer.ReceiveAsync(CmdQueryDirectory, guard);
            if (!cancelDuringRead)
            {
                await peer.RespondErrorAsync(read, StatusAccessDenied, guard);
                await peer.RespondCloseAsync(guard);
                await peer.ReceiveAsync(CmdCreate, guard);
            }

            directoryContext.Cancel();
            await peer.ExpectNoMessageAsync();
            if (cancelDuringRead)
                await ExpectContextAsync(removal, false, "readdir", path);
            else
                await ExpectPathErrorAsync(removal, "readdir", path, error => error is UnauthorizedAccessException);
        }
    }

    private static async Task TestRemoveChmodRetryAsync(CancellationToken guard)
    {
        await using var peer = await Peer.CreateAsync(guard);
        var share = await peer.MountAsync(guard);
        const string input = "./directory/file";
        const string path = "directory\\file";

        var removal = share.RemoveAsync(input);
        await DenyRemoveAsync();
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, guard), StatusObjectNameNotFound, guard);
        await ExpectPathErrorAsync(removal, "remove", path, IsOriginalPermission);

        removal = share.RemoveAsync(input);
        await DenyRemoveAsync();
        await peer.RespondCreateAsync(guard, expectedPath: path);
        await peer.RespondAsync(await peer.ReceiveAsync(CmdQueryInfo, guard), ClientResponseWire.EncodeInfo(new byte[40]), guard);
        await peer.RespondAsync(await peer.ReceiveAsync(CmdSetInfo, guard), ClientResponseWire.EncodeEmpty(CmdSetInfo), guard);
        await peer.RespondCloseAsync(guard);
        await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, guard), StatusObjectNameNotFound, guard);
        await ExpectPathErrorAsync(removal, "remove", path, error => error is FileNotFoundException);

        foreach (var removeAll in new[] { false, true })
        {
            using var context = new CancellationTokenSource();
            var view = share.WithContext(context.Token);
            removal = removeAll ? view.RemoveAllAsync(input) : view.RemoveAsync(input);
            await DenyRemoveAsync();
            await peer.RespondCreateAsync(guard, expectedPath: path);
            await peer.ReceiveAsync(CmdQueryInfo, guard);
            context.Cancel();
            await peer.ExpectNoMessageAsync();
            if (removeAll)
                await ExpectContextAsync(removal, false, "stat", path);
            else
                await ExpectPathErrorAsync(removal, "remove", path, IsOriginalPermission);
        }

        using var request = new CancellationTokenSource();
        removal = share.RemoveAllAsync(input, request.Token);
        await DenyRemoveAsync();
        await peer.RespondCreateAsync(guard, expectedPath: path);
        await peer.ReceiveAsync(CmdQueryInfo, guard);
        request.Cancel();
        await peer.RespondCloseAsync(guard);
        await ExpectContextAsync(removal, false, "chmod", path);
        await peer.ExpectNoMessageAsync();

        async Task DenyRemoveAsync() =>
            await peer.RespondErrorAsync(await peer.ReceiveAsync(CmdCreate, guard), CannotDelete, guard);

        static bool IsOriginalPermission(Exception? error) =>
            error is UnauthorizedAccessException { InnerException: SmbResponseException { Status: CannotDelete } };
    }

    private sealed class MissingSourceStream : NetworkStream
    {
        internal FileNotFoundException ReadError { get; } = new FileNotFoundException("Fixture source is missing.");

        public MissingSourceStream(Socket socket) : base(socket, ownsSocket: true) { }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var read = await base.ReadAsync(buffer, cancellationToken);
            return read == 0 && !buffer.IsEmpty ? throw ReadError : read;
        }
    }
}
