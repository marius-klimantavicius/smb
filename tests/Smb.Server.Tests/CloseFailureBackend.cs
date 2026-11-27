using Smb.Host;
using Smb.Server.Vfs;
using FileInfo = Smb.Server.Vfs.FileInfo;

internal sealed class CloseFailureBackend : IBackend, IRemover
{
    private readonly MemoryBackend _files = new MemoryBackend();

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken)
    {
        var handle = _files.Open(options, cancellationToken);
        return options.Disposition == (uint)CreateDisposition.Create
            ? new Handle(handle, options.Path)
            : handle;
    }

    public void Remove(string path, CancellationToken cancellationToken)
    {
        if (path.Contains("remove", StringComparison.Ordinal))
            throw new UnauthorizedAccessException();
        _files.Remove(path, cancellationToken);
    }

    private sealed class Handle : IHandle
    {
        private readonly IHandle _inner;
        private readonly string _path;

        private int _statCalls;
        private int _closeCalls;

        public Handle(IHandle inner, string path)
        {
            _inner = inner;
            _path = path;
        }

        public FileInfo Stat(CancellationToken cancellationToken)
        {
            // CREATE must succeed before injecting the error in CLOSE's Stat.
            _statCalls++;
            if ((_statCalls == 1 && _path.StartsWith("open-stat", StringComparison.Ordinal)) ||
                (_statCalls == 2 && _path.Contains("stat", StringComparison.Ordinal)))
                throw new FileNotFoundException();
            return _inner.Stat(cancellationToken);
        }

        public void Close(CancellationToken cancellationToken)
        {
            // A second open can observe every Close callback even after the name is removed.
            _closeCalls++;
            _inner.Write(4, [(byte)_closeCalls], cancellationToken);
            if (_closeCalls == 1 && _path.Contains("close", StringComparison.Ordinal))
                throw new ObjectNameCollisionException(_path);
            _inner.Close(cancellationToken);
        }

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) =>
            _inner.Read(offset, buffer, cancellationToken);

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) =>
            _inner.Write(offset, buffer, cancellationToken);

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
            _inner.Enumerate(pattern, cancellationToken);
    }
}

internal sealed class NonrecursiveRemoveBackend : IBackend, IRemover
{
    private readonly string _root;

    private readonly LocalBackend _files;

    public NonrecursiveRemoveBackend(string root)
    {
        _root = root;
        _files = new LocalBackend(root);
    }

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken) => _files.Open(options, cancellationToken);

    public void Remove(string path, CancellationToken cancellationToken)
    {
        if (path == "populated")
            Directory.Delete(Path.Combine(_root, "populated"), recursive: false);
        else
            _files.Remove(path, cancellationToken);
    }
}
