using Smb.Host;
using Smb.Server.Vfs;
using FileInfo = Smb.Server.Vfs.FileInfo;

internal sealed class CloseFailureBackend : IBackend, IRemover
{
    private readonly MemoryBackend files = new MemoryBackend();

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken)
    {
        var handle = files.Open(options, cancellationToken);
        return options.Disposition == (uint)CreateDisposition.Create
            ? new Handle(handle, options.Path)
            : handle;
    }

    public void Remove(string path, CancellationToken cancellationToken)
    {
        if (path.Contains("remove", StringComparison.Ordinal))
            throw new UnauthorizedAccessException();
        files.Remove(path, cancellationToken);
    }

    private sealed class Handle(IHandle inner, string path) : IHandle
    {
        private int statCalls;
        private int closeCalls;

        public FileInfo Stat(CancellationToken cancellationToken)
        {
            // CREATE must succeed before injecting the error in CLOSE's Stat.
            statCalls++;
            if ((statCalls == 1 && path.StartsWith("open-stat", StringComparison.Ordinal)) ||
                (statCalls == 2 && path.Contains("stat", StringComparison.Ordinal)))
                throw new FileNotFoundException();
            return inner.Stat(cancellationToken);
        }

        public void Close(CancellationToken cancellationToken)
        {
            // A second open can observe every Close callback even after the name is removed.
            closeCalls++;
            inner.Write(4, [(byte)closeCalls], cancellationToken);
            if (closeCalls == 1 && path.Contains("close", StringComparison.Ordinal))
                throw new ObjectNameCollisionException(path);
            inner.Close(cancellationToken);
        }

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) =>
            inner.Read(offset, buffer, cancellationToken);

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) =>
            inner.Write(offset, buffer, cancellationToken);

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
            inner.Enumerate(pattern, cancellationToken);
    }
}

internal sealed class NonrecursiveRemoveBackend(string root) : IBackend, IRemover
{
    private readonly LocalBackend files = new LocalBackend(root);

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken) => files.Open(options, cancellationToken);

    public void Remove(string path, CancellationToken cancellationToken)
    {
        if (path == "populated")
            Directory.Delete(Path.Combine(root, "populated"), recursive: false);
        else
            files.Remove(path, cancellationToken);
    }
}
