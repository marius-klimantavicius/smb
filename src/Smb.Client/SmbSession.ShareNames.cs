using System.Buffers;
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
        ArrayBufferWriter<byte>? assembled = null;
        var decoder = new Msrpc.ShareNamesDecoder();
        byte[]? buffer = null;
        // The first overflow READ fills the unused IOCTL window, even when it starts a new RPC fragment.
        bool readBeforeParsing = status == ClientWire.BufferOverflow;
        bool readFullWindow = false;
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
                    if (response.Header.First != (assembled is null) || response.ContextId != 0)
                        throw ClientWire.Broken("net share enum response");
                    var fragment = pending[Msrpc.ResponseHeaderSize..length];
                    pending = pending[length..];
                    if (response.Header.Last && !pending.IsEmpty)
                        throw ClientWire.Broken("net share enum response");

                    assembled?.Write(fragment.Span);
                    var stub = assembled?.WrittenMemory ?? fragment;
                    if (response.Header.Last)
                        return decoder.Decode(stub.Span);
                    // Go closes as soon as all records are complete. Process any buffered
                    // fragments before deciding whether another READ is needed.
                    if (status == ClientWire.BufferOverflow && pending.IsEmpty &&
                        decoder.TryDecodeBeforeTrailer(stub.Span) is { } names)
                        return names;
                    if (assembled is null)
                    {
                        assembled = new ArrayBufferWriter<byte>();
                        assembled.Write(fragment.Span);
                    }
                    continue;
                }
            }

            if (status != ClientWire.BufferOverflow || pending.Length >= Msrpc.FragmentSize)
                throw ClientWire.Broken("net share enum response");

            int window = readFullWindow ? Msrpc.FragmentSize : Msrpc.FragmentSize - pending.Length;
            int capacity = pending.Length + window;
            if (buffer is null || buffer.Length < capacity)
                buffer = new byte[capacity];
            pending.CopyTo(buffer);
            int read = await pipe.ReadAtWithContextAsync(buffer.AsMemory(pending.Length, window), 0, cancellation,
                rawErrors: true)
                .ConfigureAwait(false);
            // After an empty first READ, Go inspects the IOCTL's RPC header and can request a fresh window.
            if (read == 0 && (!readBeforeParsing || pending.Length < Msrpc.ResponseHeaderSize))
                throw ClientWire.Broken("net share enum response");
            readFullWindow = read == 0;
            pending = buffer.AsMemory(0, pending.Length + read);
            readBeforeParsing = false;
        }
    }
}
