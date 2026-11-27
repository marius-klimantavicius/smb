namespace Smb.Server.Vfs;

public delegate byte[]? PipeHandler(byte[] rpcData);

/// <summary>Handles pipe requests that may be null and returns a reply that may be null.</summary>
public delegate byte[]? NullablePipeHandler(byte[]? rpcData);

public sealed class PipeBackend : IBackend
{
    private readonly object _sync = new object();
    private readonly Dictionary<string, NullablePipeHandler> _handlers = new Dictionary<string, NullablePipeHandler>(StringComparer.Ordinal);

    /// <summary>Registers a pipe handler that always receives a non-null request array.</summary>
    public void Register(string name, PipeHandler handler)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(handler);
        RegisterHandler(name, input => handler(input ?? []));
    }

    /// <summary>Registers a pipe handler with the pinned Go pipe's request nullability.</summary>
    /// <remarks>
    /// Direct transactions pass null for empty input. On the buffered Write/Read path, an empty write
    /// on a fresh or consumed buffer passes null. An empty write over pending bytes passes an empty array.
    /// Replacing a registration affects future opens. Use <see cref="IPipeProcessor.ProcessPipeOrNull"/>
    /// for direct transactions that preserve null replies.
    /// </remarks>
    public void RegisterNullable(string name, NullablePipeHandler handler)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(handler);
        RegisterHandler(name, handler);
    }

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var path = options.Path;
        if (path.StartsWith('\\'))
            path = path[1..];
        if (path.StartsWith("PIPE\\", StringComparison.Ordinal))
            path = path[5..];
        lock (_sync)
        {
            if (!_handlers.TryGetValue(path, out var handler))
                throw new IOException($"vfs: pipe {GoText.Quote(path)} not found");
            // The Go pipe records its write timestamp before its access timestamp.
            var created = DateTimeOffset.Now;
            var written = DateTimeOffset.Now;
            var accessed = DateTimeOffset.Now;
            return new PipeHandle(handler, new FileInfo(path, 0, false, 0,
                created, accessed, written, DateTimeOffset.Now));
        }
    }

    private void RegisterHandler(string name, NullablePipeHandler handler)
    {
        lock (_sync)
            _handlers[name] = handler;
    }

    private sealed class PipeHandle : IReadResultHandle, IPipeProcessor
    {
        private readonly NullablePipeHandler _handler;
        private readonly FileInfo _info;

        private readonly object _sync = new object();
        private byte[]? _request;
        private int _requestLength;
        private byte[] _response = [];
        private int _offset;
        private bool _closed;

        public PipeHandle(NullablePipeHandler handler, FileInfo info)
        {
            _handler = handler;
            _info = info;
        }

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) =>
            ReadWithResult(offset, buffer, cancellationToken).BytesRead;

        public HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            byte[]? request;
            int requestLength;
            lock (_sync)
            {
                if (_closed)
                    return new HandleReadResult(0, true);
                if (_offset < _response.Length)
                    return new HandleReadResult(CopyResponse(buffer), false);

                request = _request;
                if (request is null)
                    return default;
                requestLength = _requestLength;
                // Detach the storage before another write can reuse it.
                _request = null;
                _response = [];
                _offset = 0;
            }

            // A zero-sized buffer marks a pending write that Go would store as nil.
            var input = request.Length == 0 ? null : request;
            if (input is not null && input.Length != requestLength)
                input = input.AsSpan(0, requestLength).ToArray();
            var response = _handler(input) ?? [];
            lock (_sync)
            {
                if (_closed)
                {
                    // Go finishes the in-flight read. A later read on this handle is already at EOF.
                    var count = Math.Min(response.Length, buffer.Length);
                    response.AsSpan(0, count).CopyTo(buffer);
                    return new HandleReadResult(count, false);
                }
                // Publishing a completed callback replaces any unread response.
                _response = response;
                _offset = 0;
                return new HandleReadResult(CopyResponse(buffer), false);
            }
        }

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
        {
            lock (_sync)
            {
                if (_closed)
                    return buffer.Length;

                if (_request is null || _request.Length < buffer.Length)
                    _request = buffer.ToArray();
                else
                    buffer.CopyTo(_request);
                _requestLength = buffer.Length;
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

        public FileInfo Stat(CancellationToken cancellationToken) => _info;

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) => [];
        public IEnumerable<FileInfo> EnumerateBytes(ReadOnlySpan<byte> pattern, CancellationToken cancellationToken) => [];

        public byte[] ProcessPipe(ReadOnlySpan<byte> input, CancellationToken cancellationToken) =>
            ProcessPipeOrNull(input, cancellationToken) ?? [];

        public byte[]? ProcessPipeOrNull(ReadOnlySpan<byte> input, CancellationToken cancellationToken) =>
            _handler(input.IsEmpty ? null : input.ToArray());

        private int CopyResponse(Span<byte> buffer)
        {
            var count = Math.Min(buffer.Length, _response.Length - _offset);
            _response.AsSpan(_offset, count).CopyTo(buffer);
            _offset += count;
            return count;
        }
    }
}
