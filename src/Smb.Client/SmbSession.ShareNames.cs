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
                Msrpc.ValidateBindAck(ack.Span, callId);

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
                await pipe.TryCloseAsync().ConfigureAwait(false);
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
        bool canRead = status == ClientWire.BufferOverflow;
        while (true)
        {
            if (pending.Length < Msrpc.HeaderSize && canRead)
            {
                buffer ??= new byte[Msrpc.FragmentSize];
                pending.CopyTo(buffer);
                int read = await pipe.ReadAtWithContextAsync(buffer.AsMemory(pending.Length), 0, cancellation)
                    .ConfigureAwait(false);
                pending = buffer.AsMemory(0, pending.Length + read);
            }

            int length = Msrpc.GetResponseFragmentLength(pending.Span, callId);
            if (pending.Length < length)
            {
                if (!canRead)
                    throw ClientWire.Broken("net share enum response");

                buffer ??= new byte[Msrpc.FragmentSize];
                pending.CopyTo(buffer);
                for (int filled = pending.Length; filled < length;)
                {
                    int read = await pipe.ReadAtWithContextAsync(buffer.AsMemory(filled, length - filled), 0, cancellation)
                        .ConfigureAwait(false);
                    if (read == 0)
                        throw ClientWire.Broken("net share enum response");
                    filled += read;
                }
                pending = buffer.AsMemory(0, length);
            }

            bool last = Msrpc.AppendResponse(stub, pending.Span[..length], first);
            pending = pending[length..];
            if (last)
            {
                if (!pending.IsEmpty)
                    throw ClientWire.Broken("net share enum response");
                return Msrpc.DecodeShareNames(stub.GetBuffer().AsSpan(0, (int)stub.Length));
            }

            first = false;
            canRead = true;
        }
    }
}
