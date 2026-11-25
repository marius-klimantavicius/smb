using System.IO.Enumeration;
using Smb.Server.Vfs;
using FileInfo = Smb.Server.Vfs.FileInfo;

namespace Smb.Host;

internal sealed class MemoryBackend : IBackend, IRemover
{
    private const int MaximumFileSize = 64 << 20;
    private readonly object sync = new();
    private readonly Node root = new("", true);

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (sync)
        {
            var (parent, name) = ResolveParent(options.Path);
            Node? node = name.Length == 0 ? root : parent.Children.GetValueOrDefault(name);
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
                node.Data = [];
            }
            return new Handle(this, parent, node);
        }
    }

    public void Remove(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (sync)
        {
            var (parent, name) = ResolveParent(path);
            if (!parent.Children.Remove(name))
                throw new FileNotFoundException(path);
        }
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
        Node parent = root;
        for (int index = 0; index < names.Count - 1; index++)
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
        public Dictionary<string, Node> Children { get; } = new(StringComparer.Ordinal);
        public byte[] Data = [];
        public DateTimeOffset Time { get; set; } = DateTimeOffset.UtcNow;
        public FileInfo Stat() => new(Name, Data.LongLength, IsDirectory, 0, Time, Time, Time, Time);
    }

    private sealed class Handle(MemoryBackend backend, Node parent, Node node) : IHandle, IRenamer, ISetInfoer
    {
        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (backend.sync)
            {
                if (offset >= node.Data.Length)
                    return 0;
                int count = Math.Min(buffer.Length, node.Data.Length - (int)offset);
                node.Data.AsSpan((int)offset, count).CopyTo(buffer);
                return count;
            }
        }

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (offset < 0 || offset > MaximumFileSize - buffer.Length)
                throw new IOException("The in-memory file exceeds the filesystem's size limit.");
            lock (backend.sync)
            {
                int end = (int)offset + buffer.Length;
                if (end > node.Data.Length)
                    Array.Resize(ref node.Data, end);
                buffer.CopyTo(node.Data.AsSpan((int)offset));
                node.Time = DateTimeOffset.UtcNow;
                return buffer.Length;
            }
        }

        public void Close(CancellationToken cancellationToken) { }

        public FileInfo Stat(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (backend.sync)
                return node.Stat();
        }

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (backend.sync)
            {
                return node.Children.OrderBy(pair => pair.Key, StringComparer.Ordinal)
                    .Where(pair => FileSystemName.MatchesSimpleExpression(pattern, pair.Key, ignoreCase: false))
                    .Select(pair => pair.Value.Stat()).ToArray();
            }
        }

        public void SetInfo(SetInfoRequest request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (backend.sync)
            {
                if (request.EndOfFile is long size && size < node.Data.Length)
                {
                    if (size < 0)
                        throw new ArgumentOutOfRangeException(nameof(request));
                    Array.Resize(ref node.Data, (int)size);
                }
                if (request.LastWriteTime is { } writeTime)
                    node.Time = writeTime;
            }
        }

        public void Rename(string newPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (backend.sync)
            {
                var (nextParent, name) = backend.ResolveParent(newPath);
                if (name.Length == 0 || ReferenceEquals(node, backend.root) || Contains(node, nextParent))
                    throw new IOException("Invalid in-memory rename destination.");
                parent.Children.Remove(node.Name);
                node.Name = name;
                nextParent.Children[name] = node;
                parent = nextParent;
            }
        }

        private static bool Contains(Node ancestor, Node node)
        {
            if (ReferenceEquals(ancestor, node))
                return true;
            return ancestor.Children.Values.Any(child => Contains(child, node));
        }
    }
}
