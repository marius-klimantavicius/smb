using Smb.Client;
using Smb.Wire;
using static Smb.Wire.WireConstants;

public sealed partial class ResponseBufferTests
{
    private static async Task TestWholeFileCloseContextAsync(CancellationToken guard)
    {
        const string path = "remote.bin";
        byte[] data = [42];

        await using var peer = await Peer.CreateAsync(guard);
        var share = await peer.MountAsync(guard);

        foreach (var write in new[] { false, true })
        {
        foreach (var (perCall, ioFailed) in new[] { (false, false), (false, true), (true, false) })
        {
            using var cancellation = new CancellationTokenSource();
            var view = perCall ? share : share.WithContext(cancellation.Token);
            var callToken = perCall ? cancellation.Token : CancellationToken.None;
            Task<byte[]>? read = null;
            Task operation;
            if (write)
            {
                operation = view.WriteFileAsync(path, data, cancellationToken: callToken);
                await peer.RespondCreateAsync(guard, expectedPath: path);

                var request = await peer.ReceiveWriteAsync(0, data, guard);
                if (ioFailed)
                    await peer.RespondErrorAsync(request, StatusAccessDenied, guard);
                else
                    await peer.RespondAsync(request, ClientResponseWire.EncodeWrite(1, 0), guard);
            }
            else
            {
                read = view.ReadFileAsync(path, callToken);
                operation = read;
                await peer.RespondCreateAsync(guard, expectedPath: path);
                await peer.RespondReadAsync(await peer.ReceiveReadAsync(0, 512, guard), data, guard);
                await peer.RespondErrorAsync(await peer.ReceiveReadAsync(1, 511, guard), ioFailed ? StatusAccessDenied : StatusEndOfFile, guard);
            }

            var close = await peer.ReceiveAsync(CmdClose, guard);
            cancellation.Cancel();
            if (perCall)
            {
                if (operation.IsCompleted)
                    throw new InvalidOperationException("Per-call cancellation interrupted the pending whole-file CLOSE.");

                await peer.RespondAsync(close, Peer.EncodeBody(new CloseResponse().Append), guard);
            }

            if (ioFailed)
            {
                await ExpectPathErrorAsync(operation.WaitAsync(guard), write ? "write" : "read", path, cause => cause is UnauthorizedAccessException);
                if (read != null && (read.Exception?.InnerException is not SmbPathException error || !error.PartialData.Span.SequenceEqual(data)))
                    throw new InvalidOperationException("The canceled CLOSE lost the partial read.");
            }
            else if (write && !perCall)
            {
                await ExpectPathErrorAsync(operation.WaitAsync(guard), "close", path, cause => cause is SmbContextException error && error.CancellationToken == cancellation.Token);
            }
            else if (write)
            {
                await operation.WaitAsync(guard);
            }
            else if (!(await read!.WaitAsync(guard)).AsSpan().SequenceEqual(data))
            {
                throw new InvalidOperationException("The canceled CLOSE lost the completed read.");
            }

            if (!perCall)
                await peer.RespondAsync(close, Peer.EncodeBody(new CloseResponse().Append), guard);
        }
        }
    }
}
