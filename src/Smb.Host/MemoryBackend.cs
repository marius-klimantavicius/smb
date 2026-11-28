using System.Text;
using Smb.Server.Vfs;
using FileInfo = Smb.Server.Vfs.FileInfo;
using FiletimeTimestamp = Smb.Wire.FiletimeTimestamp;

namespace Smb.Host;

internal sealed class MemoryBackend : IBackend, IRemover
{
    private readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
    private readonly Node _root = new Node("", true);

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
    {
        using var lease = Acquire(cancellationToken);
        var (parent, name) = ResolveParent(options.Path);
        var node = name.Length == 0 ? _root : parent.Children.GetValueOrDefault(name);
        var disposition = (CreateDisposition)options.Disposition;
        if (!options.CreateDir && disposition == CreateDisposition.Create && node is not null)
            throw new ObjectNameCollisionException(options.Path);
        if (node is null)
        {
            if (!options.CreateDir && disposition is not (CreateDisposition.Create or CreateDisposition.OpenIf or
                CreateDisposition.Supersede or CreateDisposition.Overwrite or CreateDisposition.OverwriteIf))
                throw new FileNotFoundException(options.Path);
            node = new Node(name, options.CreateDir);
            parent.Children.Add(name, node);
        }
        else if (!options.CreateDir && disposition is CreateDisposition.Supersede or
            CreateDisposition.Overwrite or CreateDisposition.OverwriteIf)
        {
            node.Data.Truncate(0);
        }
        return new Handle(this, node);
    }

    public void Remove(string path, CancellationToken cancellationToken = default)
    {
        using var lease = Acquire(cancellationToken);
        var (parent, name) = ResolveParent(path);
        if (!parent.Children.Remove(name))
            throw new FileNotFoundException(path);
    }

    private Lease Acquire(CancellationToken cancellationToken)
    {
        _gate.Wait(cancellationToken);
        return new Lease(_gate);
    }

    private (Node Parent, string Name) ResolveParent(string path)
    {
        var names = new List<string>();
        foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".")
                continue;
            if (part == "..")
            {
                if (names.Count > 0)
                    names.RemoveAt(names.Count - 1);
                continue;
            }
            names.Add(part);
        }
        var parent = _root;
        for (var index = 0; index < names.Count - 1; index++)
        {
            if (!parent.Children.TryGetValue(names[index], out var next) || !next.IsDirectory)
                throw new DirectoryNotFoundException(path);
            parent = next;
        }
        return (parent, names.Count > 0 ? names[^1] : string.Empty);
    }

    private static bool MatchesGlob(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> name)
    {
        int patternIndex = 0, nameIndex = 0;
        int star = -1, mark = 0;
        while (nameIndex < name.Length)
        {
            if (patternIndex < pattern.Length && (pattern[patternIndex] == '?' || pattern[patternIndex] == name[nameIndex]))
            {
                patternIndex++;
                nameIndex++;
            }
            else if (patternIndex < pattern.Length && pattern[patternIndex] == '*')
            {
                star = patternIndex++;
                mark = nameIndex;
            }
            else if (star >= 0)
            {
                patternIndex = star + 1;
                nameIndex = ++mark;
            }
            else
                return false;
        }

        while (patternIndex < pattern.Length && pattern[patternIndex] == '*')
            patternIndex++;
        return patternIndex == pattern.Length;
    }

    private readonly struct Lease : IDisposable
    {
        private readonly SemaphoreSlim _gate;

        public Lease(SemaphoreSlim gate)
        {
            _gate = gate;
        }

        public void Dispose() => this._gate.Release();
    }

    private sealed class Node
    {
        public string Name { get; set; }
        public bool IsDirectory { get; }
        public Dictionary<string, Node> Children { get; }
        public SparseFile Data { get; }
        public DateTimeOffset Time { get; set; }
        public FiletimeTimestamp? Timestamp { get; set; }

        public Node(string name, bool isDirectory)
        {
            Name = name;
            IsDirectory = isDirectory;
            Children = new Dictionary<string, Node>(StringComparer.Ordinal);
            Data = new SparseFile();
            Time = DateTimeOffset.Now;
        }

        public FileInfo Stat() =>
            new FileInfo(Name, Data.Length, IsDirectory, 0, Time, Time, Time, Time)
        {
            CreationTimestamp = Timestamp,
            LastAccessTimestamp = Timestamp,
            LastWriteTimestamp = Timestamp,
            ChangeTimestamp = Timestamp,
        };
    }

    private sealed class SparseFile
    {
        private const int PageSize = 4 * 1024;
        private Dictionary<long, byte[]>? _pages;
        public long Length { get; private set; }

        public int Read(long offset, Span<byte> buffer)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            if (offset >= Length)
                return 0;

            var length = (int)Math.Min(buffer.Length, Length - offset);
            var remaining = buffer[..length];
            while (!remaining.IsEmpty)
            {
                var pageOffset = (int)(offset % PageSize);
                var count = Math.Min(remaining.Length, PageSize - pageOffset);
                if (_pages is not null && _pages.TryGetValue(offset / PageSize, out var page))
                    page.AsSpan(pageOffset, count).CopyTo(remaining);
                else
                    remaining[..count].Clear();

                offset += count;
                remaining = remaining[count..];
            }
            return length;
        }

        public void Write(long offset, ReadOnlySpan<byte> buffer)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            if (offset > long.MaxValue - buffer.Length)
                throw new IOException("The in-memory write extends beyond the supported file offset.");

            while (!buffer.IsEmpty)
            {
                var number = offset / PageSize;
                var pageOffset = (int)(offset % PageSize);
                var count = Math.Min(buffer.Length, PageSize - pageOffset);
                _pages ??= [];
                if (!_pages.TryGetValue(number, out var page))
                    _pages.Add(number, page = new byte[PageSize]);
                buffer[..count].CopyTo(page.AsSpan(pageOffset, count));

                offset += count;
                buffer = buffer[count..];
            }
            Length = Math.Max(Length, offset);
        }

        public void Truncate(long length)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(length);
            if (length >= Length)
                return;

            if (length == 0)
            {
                _pages = null;
            }
            else if (_pages is not null)
            {
                var firstRemoved = length / PageSize;
                var finalCount = (int)(length % PageSize);
                if (finalCount != 0)
                {
                    if (_pages.TryGetValue(firstRemoved, out var last))
                        last.AsSpan(finalCount).Clear();
                    firstRemoved++;
                }

                foreach (var number in _pages.Keys)
                {
                    if (number >= firstRemoved)
                        _pages.Remove(number);
                }
            }
            Length = length;
        }
    }

    private sealed class Handle : IReadResultHandle, IRenamer, ISetInfoer, IFileIdentity
    {
        private readonly MemoryBackend _backend;
        private readonly Node _node;

        object IFileIdentity.FileIdentity => _node;

        public Handle(MemoryBackend backend, Node node)
        {
            _backend = backend;
            _node = node;
        }

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            using var lease = _backend.Acquire(cancellationToken);
            return _node.Data.Read(offset, buffer);
        }

        // The Go memory handle returns a nil error even when the offset is past the end.
        public HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken) => new HandleReadResult(Read(offset, buffer, cancellationToken), isEndOfFile: false);

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
        {
            using var lease = _backend.Acquire(cancellationToken);
            _node.Data.Write(offset, buffer);
            _node.Time = DateTimeOffset.Now;
            _node.Timestamp = null;
            return buffer.Length;
        }

        public void Close(CancellationToken cancellationToken) { }

        public FileInfo Stat(CancellationToken cancellationToken)
        {
            using var lease = _backend.Acquire(cancellationToken);
            return _node.Stat();
        }

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
            EnumeratePattern(pattern is "" or "*" ? [] : Encoding.UTF8.GetBytes(pattern), cancellationToken);

        public IEnumerable<FileInfo> EnumerateBytes(ReadOnlySpan<byte> pattern, CancellationToken cancellationToken) =>
            EnumeratePattern(pattern.SequenceEqual("*"u8) ? [] : pattern.ToArray(), cancellationToken);

        public void SetInfo(SetInfoRequest request, CancellationToken cancellationToken)
        {
            using var lease = _backend.Acquire(cancellationToken);
            if (request.EndOfFile is { } size)
                _node.Data.Truncate(size);
            if (request.LastWriteTimestamp.HasValue || request.LastWriteTime.HasValue)
            {
                _node.Time = request.LastWriteTime.GetValueOrDefault();
                _node.Timestamp = request.LastWriteTimestamp;
            }
        }

        public void Rename(string newPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            using var lease = _backend.Acquire(cancellationToken);
            var (nextParent, name) = _backend.ResolveParent(newPath);
            if (name.Length == 0 || ReferenceEquals(_node, _backend._root) || Contains(_node, nextParent))
                throw new IOException("Invalid in-memory rename destination.");
            // The Go example uses the stored basename to remove an entry at the root.
            // A nested directory entry keeps its original key and refers to the same node.
            if (_backend._root.Children.TryGetValue(_node.Name, out var previous) && ReferenceEquals(previous, _node))
                _backend._root.Children.Remove(_node.Name);
            _node.Name = name;
            nextParent.Children[name] = _node;
        }

        private IEnumerable<FileInfo> EnumeratePattern(byte[] pattern, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return pattern.Length == 0 ? EnumerateAll() : EnumerateMatches();

            IEnumerable<FileInfo> EnumerateAll()
            {
                // The iterator can resume or dispose on another thread.
                using var lease = _backend.Acquire(cancellationToken);
                var children = _node.Children.ToArray();
                Array.Sort(children, static (left, right) => Utf8StringOrder.Compare(left.Key, right.Key));
                foreach (var entry in children)
                    yield return entry.Value.Stat();
            }

            IEnumerable<FileInfo> EnumerateMatches()
            {
                using var lease = _backend.Acquire(cancellationToken);
                var entries = new List<(byte[] Key, Node Child)>();
                foreach (var (name, child) in _node.Children)
                {
                    var key = Encoding.UTF8.GetBytes(name);
                    if (MatchesGlob(pattern, key))
                        entries.Add((key, child));
                }

                entries.Sort(static (left, right) => left.Key.AsSpan().SequenceCompareTo(right.Key));
                foreach (var entry in entries)
                    yield return entry.Child.Stat();
            }
        }

        private static bool Contains(Node ancestor, Node node)
        {
            if (!ancestor.IsDirectory)
                return false;
            var visited = new HashSet<Node> { ancestor };
            var pending = new Stack<Node>();
            pending.Push(ancestor);
            while (pending.TryPop(out var current))
            {
                if (ReferenceEquals(current, node))
                    return true;
                foreach (var child in current.Children.Values)
                {
                    if (child.IsDirectory && visited.Add(child))
                        pending.Push(child);
                }
            }
            return false;
        }
    }
}
