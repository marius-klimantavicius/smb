using System.Buffers;

namespace Smb.Transport;

/// <summary>A received Direct-TCP message. Dispose it before reading the next frame.</summary>
public sealed class DirectTcpFrame : IDisposable
{
    private readonly object _sync;
    private DirectTcpConnection? _connection;
    private ReadOnlySequence<byte> _payload;
    // A partial read is already backed by this rental. A multi-segment pipe payload rents on demand.
    private byte[]? _rented;

    internal DirectTcpFrame(DirectTcpConnection connection, object sync, ReadOnlySequence<byte> payload, byte[]? rented)
    {
        _connection = connection;
        _sync = sync;
        _payload = payload;
        _rented = rented;
    }

    /// <summary>The payload is valid until this frame or its connection is disposed.</summary>
    public ReadOnlySequence<byte> Payload
    {
        get
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_connection is null, this);
                return _payload;
            }
        }
    }

    /// <summary>
    /// Borrows the payload as contiguous memory until this frame or its connection is disposed.
    /// A single-segment payload is returned directly. A multi-segment payload is copied into
    /// pooled storage on the first call, and later calls return the same memory.
    /// </summary>
    public ReadOnlyMemory<byte> GetPayloadMemory()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_connection is null, this);
            if (_payload.IsSingleSegment)
                return _payload.First;

            int length = (int)_payload.Length;
            if (_rented is null)
            {
                var buffer = ArrayPool<byte>.Shared.Rent(length);
                try
                {
                    _payload.CopyTo(buffer);
                    _rented = buffer;
                }
                catch
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                    throw;
                }
            }

            return _rented.AsMemory(0, length);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_connection is null)
                return;

            var connection = _connection;
            var end = _payload.End;
            var rented = _rented;
            // A partial read has already advanced the pipe and is the only single-segment rental.
            bool advancePipe = rented is null || !_payload.IsSingleSegment;
            _connection = null;
            _payload = default;
            _rented = null;
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
            connection.ReleaseFrame(end, advancePipe);
        }
    }
}
