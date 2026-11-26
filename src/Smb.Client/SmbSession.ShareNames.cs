using System.Security.Cryptography;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbSession
{
    /// <summary>Enumerates shares using the server service RPC interface over IPC$.</summary>
    public async Task<IReadOnlyList<string>> ListShareNamesAsync(CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(context, cancellationToken);
        SmbShare share = await MountCoreAsync("IPC$", scope.Context).ConfigureAwait(false);
        try
        {
            SmbFile pipe = await share.WithOperationContext(scope.Context)
                .OpenFileAsync("srvsvc", FileMode.Open, FileAccess.ReadWrite).ConfigureAwait(false);
            try
            {
                uint callId = ClientWire.U32(RandomNumberGenerator.GetBytes(4));
                var (ack, _) = await pipe.IoctlAsync(FSCTLPipeTransceive, Msrpc.EncodeBind(callId),
                    Msrpc.FragmentSize, scope.Context).ConfigureAwait(false);
                _ = Msrpc.DecodeBindAck(ack.Span, callId);

                callId = unchecked(callId + 1);
                var (output, status) = await pipe.IoctlAsync(FSCTLPipeTransceive,
                    Msrpc.EncodeShareEnum(callId, serverName), 1024, scope.Context, admitOverflow: true)
                    .ConfigureAwait(false);
                return await ReadShareNamesAsync(pipe, output, status, callId, scope.Context).ConfigureAwait(false);
            }
            catch (Exception error) when (SmbShare.IsOperationError(error))
            {
                throw new SmbPathException("listSharenames", pipe.Name, error);
            }
            finally
            {
                // Go defers Close on the session-context pipe and Umount on the original IPC$ share.
                await pipe.TryCloseAsync(context).ConfigureAwait(false);
            }
        }
        finally
        {
            try
            {
                await share.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception error) when (SmbShare.IsOperationError(error))
            {
            }
        }
    }

    private static async Task<IReadOnlyList<string>> ReadShareNamesAsync(SmbFile pipe, ReadOnlyMemory<byte> pending,
        uint status, uint callId, OperationCancellation cancellation)
    {
        using var stub = new MemoryStream();
        byte[]? buffer = null;
        bool first = true;
        // The first overflow READ fills the unused IOCTL window, even when it starts a new RPC fragment.
        bool readBeforeParsing = status == ClientWire.BufferOverflow;
        while (true)
        {
            if (!readBeforeParsing && pending.Length >= Msrpc.ResponseHeaderSize)
            {
                var response = Msrpc.DecodeResponseHeader(pending.Span, callId);
                int length = response.Header.FragmentLength;
                // Only overflow reassembly is limited to the continuation READ window.
                if (status == ClientWire.BufferOverflow && length > Msrpc.FragmentSize)
                    throw ClientWire.Broken("net share enum response");

                if (pending.Length >= length)
                {
                    bool last = Msrpc.AppendResponse(stub, pending.Span[..length], response, first);
                    pending = pending[length..];
                    if (last)
                    {
                        if (!pending.IsEmpty)
                            throw ClientWire.Broken("net share enum response");
                        return Msrpc.DecodeShareNames(stub.GetBuffer().AsSpan(0, (int)stub.Length));
                    }
                    first = false;
                    continue;
                }
            }

            if (status != ClientWire.BufferOverflow || pending.Length >= Msrpc.FragmentSize)
                throw ClientWire.Broken("net share enum response");

            buffer ??= new byte[Msrpc.FragmentSize];
            pending.CopyTo(buffer);
            int read = await pipe.ReadAtWithContextAsync(buffer.AsMemory(pending.Length), 0, cancellation, rawErrors: true)
                .ConfigureAwait(false);
            if (read == 0)
                throw ClientWire.Broken("net share enum response");
            pending = buffer.AsMemory(0, pending.Length + read);
            readBeforeParsing = false;
        }
    }
}
