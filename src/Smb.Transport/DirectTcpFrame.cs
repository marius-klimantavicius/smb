using System.Buffers;

namespace Smb.Transport;

/// <summary>A received Direct-TCP message. Dispose it before reading the next frame.</summary>
public sealed class DirectTcpFrame : IDisposable
{
    private readonly object _sync;
    private readonly ReadOnlySequence<byte> _payload;
    private Action? _release;

    internal DirectTcpFrame(object sync, ReadOnlySequence<byte> payload, Action release)
    {
        _sync = sync;
        _payload = payload;
        _release = release;
    }

    /// <summary>The payload is valid until this frame or its connection is disposed.</summary>
    public ReadOnlySequence<byte> Payload
    {
        get
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_release is null, this);
                return _payload;
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            Action? release = _release;
            _release = null;
            release?.Invoke();
        }
    }
}
