using System.Text;
using Smb.Server.Vfs;
using FileInfo = Smb.Server.Vfs.FileInfo;
using FiletimeTimestamp = Smb.Wire.FiletimeTimestamp;

namespace Smb.Host;

internal sealed class MemoryBackend : IBackend, IRemover
{
    private readonly SemaphoreSlim gate = new SemaphoreSlim(1, 1);
    private readonly Node root = new Node("", true);

    private Lease Acquire(CancellationToken cancellationToken)
    {
        gate.Wait(cancellationToken);
        return new Lease(gate);
    }

    private readonly struct Lease(SemaphoreSlim gate) : IDisposable
    {
        public void Dispose() => gate.Release();
    }

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
    {
        using var lease = Acquire(cancellationToken);
        var (parent, name) = ResolveParent(options.Path);
        var node = name.Length == 0 ? root : parent.Children.GetValueOrDefault(name);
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
        var parent = root;
        for (var index = 0; index < names.Count - 1; index++)
        {
            if (!parent.Children.TryGetValue(names[index], out var next) || !next.IsDirectory)
                throw new DirectoryNotFoundException(path);
            parent = next;
        }
        return (parent, names.Count > 0 ? names[^1] : string.Empty);
    }

    private sealed class Node(string name, bool isDirectory)
    {
        public string Name { get; set; } = name;
        public bool IsDirectory { get; } = isDirectory;
        public Dictionary<string, Node> Children { get; } = new Dictionary<string, Node>(StringComparer.Ordinal);
        public SparseFile Data { get; } = new SparseFile();
        public DateTimeOffset Time { get; set; } = DateTimeOffset.Now;
        public FiletimeTimestamp? Timestamp { get; set; }

        public FileInfo Stat() =>
            new FileInfo(Name, Data.Length, IsDirectory, 0, Time, Time, Time, Time)
        {
            CreationTimestamp = Timestamp,
            LastAccessTimestamp = Timestamp,
            LastWriteTimestamp = Timestamp,
            ChangeTimestamp = Timestamp
        };
    }

    private sealed class SparseFile
    {
        private const int PageSize = 4 * 1024;
        private Dictionary<long, byte[]>? pages;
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
                if (pages is not null && pages.TryGetValue(offset / PageSize, out var page))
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
                pages ??= [];
                if (!pages.TryGetValue(number, out var page))
                    pages.Add(number, page = new byte[PageSize]);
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
                pages = null;
            }
            else if (pages is not null)
            {
                var firstRemoved = length / PageSize;
                var finalCount = (int)(length % PageSize);
                if (finalCount != 0)
                {
                    if (pages.TryGetValue(firstRemoved, out var last))
                        last.AsSpan(finalCount).Clear();
                    firstRemoved++;
                }

                foreach (var number in pages.Keys)
                {
                    if (number >= firstRemoved)
                        pages.Remove(number);
                }
            }
            Length = length;
        }
    }

    private sealed class Handle(MemoryBackend backend, Node node) : IReadResultHandle, IRenamer, ISetInfoer, IFileIdentity
    {
        object IFileIdentity.FileIdentity => node;

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            using var lease = backend.Acquire(cancellationToken);
            return node.Data.Read(offset, buffer);
        }

        // The Go memory handle returns a nil error even when the offset is past the end.
        public HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken) => new HandleReadResult(Read(offset, buffer, cancellationToken), IsEndOfFile: false);

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
        {
            using var lease = backend.Acquire(cancellationToken);
            node.Data.Write(offset, buffer);
            node.Time = DateTimeOffset.Now;
            node.Timestamp = null;
            return buffer.Length;
        }

        public void Close(CancellationToken cancellationToken) { }

        public FileInfo Stat(CancellationToken cancellationToken)
        {
            using var lease = backend.Acquire(cancellationToken);
            return node.Stat();
        }

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
            EnumeratePattern(pattern is "" or "*" ? [] : Encoding.UTF8.GetBytes(pattern), cancellationToken);

        public IEnumerable<FileInfo> EnumerateBytes(ReadOnlySpan<byte> pattern, CancellationToken cancellationToken) =>
            EnumeratePattern(pattern.SequenceEqual("*"u8) ? [] : pattern.ToArray(), cancellationToken);

        private IEnumerable<FileInfo> EnumeratePattern(byte[] pattern, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return pattern.Length == 0 ? EnumerateAll() : EnumerateMatches();

            IEnumerable<FileInfo> EnumerateAll()
            {
                // The iterator can resume or dispose on another thread.
                using var lease = backend.Acquire(cancellationToken);
                var children = node.Children.ToArray();
                Array.Sort(children, static (left, right) => Utf8StringOrder.Compare(left.Key, right.Key));
                foreach (var entry in children)
                    yield return entry.Value.Stat();
            }

            IEnumerable<FileInfo> EnumerateMatches()
            {
                using var lease = backend.Acquire(cancellationToken);
                var entries = new List<(byte[] Key, Node Child)>();
                foreach (var (name, child) in node.Children)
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

        public void SetInfo(SetInfoRequest request, CancellationToken cancellationToken)
        {
            using var lease = backend.Acquire(cancellationToken);
            if (request.EndOfFile is { } size)
                node.Data.Truncate(size);
            if (request.LastWriteTimestamp.HasValue || request.LastWriteTime.HasValue)
            {
                node.Time = request.LastWriteTime.GetValueOrDefault();
                node.Timestamp = request.LastWriteTimestamp;
            }
        }

        public void Rename(string newPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            using var lease = backend.Acquire(cancellationToken);
            var (nextParent, name) = backend.ResolveParent(newPath);
            if (name.Length == 0 || ReferenceEquals(node, backend.root) || Contains(node, nextParent))
                throw new IOException("Invalid in-memory rename destination.");
            // The Go example uses the stored basename to remove an entry at the root.
            // A nested directory entry keeps its original key and refers to the same node.
            if (backend.root.Children.TryGetValue(node.Name, out var previous) && ReferenceEquals(previous, node))
                backend.root.Children.Remove(node.Name);
            node.Name = name;
            nextParent.Children[name] = node;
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
}
