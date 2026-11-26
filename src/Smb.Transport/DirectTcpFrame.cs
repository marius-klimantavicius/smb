using System.Buffers;
using System.Runtime.InteropServices;

namespace Smb.Transport;

/// <summary>A received Direct-TCP message. Dispose it before reading the next frame.</summary>
public sealed class DirectTcpFrame : IDisposable
{
    private readonly object _sync;
    private DirectTcpConnection? _connection;
    private ReadOnlySequence<byte> _payload;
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

            return GetRentedMemory();
        }
    }

    /// <summary>Borrows contiguous writable payload bytes until this frame or its connection is disposed.</summary>
    /// <remarks>
    /// Reuses frame-owned buffers and contiguous array storage in the connection's stream reader.
    /// Other payloads are copied once into pooled memory. Subsequent frame accessors see edits.
    /// Earlier views of the original pipe storage keep their original bytes when a copy is required.
    /// Obtain this view before parsing fields that should reflect later edits.
    /// </remarks>
    public Memory<byte> GetWritablePayloadMemory()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_connection is null, this);
            if (_payload.IsEmpty)
                return Memory<byte>.Empty;

            // A caller-supplied PipeReader may lend arrays shared with read-only consumers.
            if (_rented is null && _connection.UnderlyingStream is not null && _payload.IsSingleSegment &&
                MemoryMarshal.TryGetArray(_payload.First, out var segment))
                return segment.AsMemory();

            var writable = GetRentedMemory();
            _payload = new ReadOnlySequence<byte>(writable);
            return writable;
        }
    }

    private Memory<byte> GetRentedMemory()
    {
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

    public void Dispose()
    {
        lock (_sync)
        {
            if (_connection is null)
                return;

            var connection = _connection;
            var rented = _rented;
            _connection = null;
            _payload = default;
            _rented = null;
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
            connection.ReleaseFrame();
        }
    }
}
