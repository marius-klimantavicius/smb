namespace Smb.Server.Vfs;

public delegate byte[]? PipeHandler(byte[] rpcData);

public sealed class PipeBackend : IBackend
{
    private readonly object _sync = new();
    private readonly Dictionary<string, PipeHandler> _handlers = new(StringComparer.Ordinal);

    public void Register(string name, PipeHandler handler)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(handler);
        lock (_sync)
            _handlers[name] = handler;
    }

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        string path = options.Path;
        if (path.StartsWith('\\'))
            path = path[1..];
        if (path.StartsWith("PIPE\\", StringComparison.Ordinal))
            path = path[5..];
        lock (_sync)
        {
            if (!_handlers.TryGetValue(path, out var handler))
                throw new IOException($"vfs: pipe \"{path}\" not found");
            return new PipeHandle(handler, new FileInfo(path, 0, false, 0,
                DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow));
        }
    }

    private sealed class PipeHandle(PipeHandler handler, FileInfo info) : IReadResultHandle, IPipeProcessor
    {
        private readonly object _sync = new();
        private byte[]? _request;
        private byte[] _response = [];
        private int _offset;
        private bool _closed;

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) =>
            ReadWithResult(offset, buffer, cancellationToken).BytesRead;

        public HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            byte[]? input;
            lock (_sync)
            {
                if (_closed)
                    return new(0, true);
                if (_offset < _response.Length)
                    return new(CopyResponse(buffer), false);

                input = _request;
                if (input is null)
                    return default;
                _request = null;
                _response = [];
                _offset = 0;
            }

            byte[] response = handler(input) ?? [];
            lock (_sync)
            {
                if (_closed)
                {
                    // Go finishes the in-flight read. A later read on this handle is already at EOF.
                    int count = Math.Min(response.Length, buffer.Length);
                    response.AsSpan(0, count).CopyTo(buffer);
                    return new(count, false);
                }
                // Publishing a completed callback replaces any unread response.
                _response = response;
                _offset = 0;
                return new(CopyResponse(buffer), false);
            }
        }

        private int CopyResponse(Span<byte> buffer)
        {
            int count = Math.Min(buffer.Length, _response.Length - _offset);
            _response.AsSpan(_offset, count).CopyTo(buffer);
            _offset += count;
            return count;
        }

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
        {
            lock (_sync)
            {
                if (!_closed)
                    _request = buffer.ToArray();
                return buffer.Length;
            }
        }

        public void Close(CancellationToken cancellationToken)
        {
            lock (_sync)
            {
                _closed = true;
                _request = null;
                _response = [];
                _offset = 0;
            }
        }

        public FileInfo Stat(CancellationToken cancellationToken) => info;

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) => [];

        public byte[] ProcessPipe(ReadOnlySpan<byte> input, CancellationToken cancellationToken) =>
            handler(input.ToArray()) ?? [];
    }
}
