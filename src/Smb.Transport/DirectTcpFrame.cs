using System.Buffers;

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

    public void Dispose()
    {
        lock (_sync)
        {
            if (_connection is null)
                return;

            var connection = _connection;
            var end = _payload.End;
            var rented = _rented;
            _connection = null;
            _payload = default;
            _rented = null;
            connection.ReleaseFrame(end, rented);
        }
    }
}
