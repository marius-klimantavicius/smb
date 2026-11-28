using System.Text;
using System.Text.Unicode;
using Smb.Wire;

namespace Smb.Server.Vfs;

public interface IShare
{
    string Name { get; }
    IBackend Backend { get; }
}

public sealed record DiskShare : IShare
{
    public string Name { get; init; }
    public IBackend Backend { get; init; }

    public DiskShare(string name, IBackend backend)
    {
        Name = name;
        Backend = backend;
    }
}

public enum CreateDisposition : uint
{
    Supersede,
    Open,
    Create,
    OpenIf,
    Overwrite,
    OverwriteIf,
}

public sealed record OpenOptions
{
    public string Path { get; init; }
    public uint Disposition { get; init; }
    public bool CreateDir { get; init; }
    public bool Append { get; init; }

    internal bool WriteDataRequested { get; init; }

    public OpenOptions(string path, uint disposition, bool createDir = false, bool append = false)
    {
        Path = path;
        Disposition = disposition;
        CreateDir = createDir;
        Append = append;
    }

    /// <summary>Creates options with an empty path and the supersede disposition.</summary>
    public OpenOptions() : this(string.Empty, CreateDisposition.Supersede) { }

    public OpenOptions(string path, CreateDisposition disposition, bool createDir = false, bool append = false)
        : this(path, (uint)disposition, createDir, append)
    {
    }
}

public sealed record FileInfo
{
    private readonly string _name;
    private readonly DateTimeOffset _creationTime;
    private readonly DateTimeOffset _lastAccess;
    private readonly DateTimeOffset _lastWrite;
    private readonly DateTimeOffset _changeTime;

    public long Size { get; init; }
    public bool IsDir { get; init; }
    public uint Attributes { get; init; }
    internal bool UseStoredAttributes { get; init; }

    public string Name
    {
        get => _name;
        init { _name = value; OriginalNameOctets = null; }
    }

    // Latin-1 stores each input byte in one immutable code unit, preserving record value equality.
    internal string? OriginalNameOctets { get; private init; }

    public DateTimeOffset CreationTime
    {
        get => _creationTime;
        init { _creationTime = value; CreationTimestamp = null; }
    }

    public DateTimeOffset LastAccess
    {
        get => _lastAccess;
        init { _lastAccess = value; LastAccessTimestamp = null; }
    }

    public DateTimeOffset LastWrite
    {
        get => _lastWrite;
        init { _lastWrite = value; LastWriteTimestamp = null; }
    }

    public DateTimeOffset ChangeTime
    {
        get => _changeTime;
        init { _changeTime = value; ChangeTimestamp = null; }
    }

    // Exact timestamps take precedence in SMB responses until the corresponding date property is assigned.
    public FiletimeTimestamp? CreationTimestamp { get; init; }
    public FiletimeTimestamp? LastAccessTimestamp { get; init; }
    public FiletimeTimestamp? LastWriteTimestamp { get; init; }
    public FiletimeTimestamp? ChangeTimestamp { get; init; }

    public FileInfo(string name, long size, bool isDir, uint attributes, DateTimeOffset creationTime, DateTimeOffset lastAccess, DateTimeOffset lastWrite, DateTimeOffset changeTime)
    {
        Size = size;
        IsDir = isDir;
        Attributes = attributes;
        _name = name;
        _creationTime = creationTime;
        _lastAccess = lastAccess;
        _lastWrite = lastWrite;
        _changeTime = changeTime;
    }

    /// <summary>Creates file metadata with an empty name, zero size and unset timestamps.</summary>
    public FileInfo() : this(string.Empty, 0, false, 0, default, default, default, default) { }

    /// <summary>Returns metadata with a byte-valued UTF-8 name, preserving bytes that cannot be decoded.</summary>
    public FileInfo WithUtf8Name(ReadOnlySpan<byte> bytes) =>
        Utf8.IsValid(bytes) ? this with { Name = Encoding.UTF8.GetString(bytes) } : this with { Name = FileSystemInformation.DecodeUtf8Name(bytes), OriginalNameOctets = Encoding.Latin1.GetString(bytes) };

    /// <summary>Returns an independent copy of the name bytes supplied by the backend.</summary>
    public byte[] GetUtf8NameBytes() => OriginalNameOctets is { } original ? Encoding.Latin1.GetBytes(original) : Encoding.UTF8.GetBytes(Name);
}

public sealed record SetInfoRequest
{
    public DateTimeOffset? CreationTime
    {
        get => CreationTimestamp is { } time ? AsDateTimeOffset(time) : field;
        init { field = value; CreationTimestamp = null; }
    }

    public DateTimeOffset? LastAccessTime
    {
        get => LastAccessTimestamp is { } time ? AsDateTimeOffset(time) : field;
        init { field = value; LastAccessTimestamp = null; }
    }

    public DateTimeOffset? LastWriteTime
    {
        get => LastWriteTimestamp is { } time ? AsDateTimeOffset(time) : field;
        init { field = value; LastWriteTimestamp = null; }
    }

    public DateTimeOffset? ChangeTime
    {
        get => ChangeTimestamp is { } time ? AsDateTimeOffset(time) : field;
        init { field = value; ChangeTimestamp = null; }
    }

    // SMB supplies the exact timestamp for each nonzero FILETIME. The corresponding
    // DateTimeOffset property is null if that timestamp is outside its range.
    public FiletimeTimestamp? CreationTimestamp { get; init; }
    public FiletimeTimestamp? LastAccessTimestamp { get; init; }
    public FiletimeTimestamp? LastWriteTimestamp { get; init; }
    public FiletimeTimestamp? ChangeTimestamp { get; init; }
    public uint? Attributes { get; init; }
    public long? EndOfFile { get; init; }

    private static DateTimeOffset? AsDateTimeOffset(FiletimeTimestamp timestamp) => timestamp.TryToDateTimeOffset(out var time) ? time : null;
}

public interface IBackend
{
    IHandle Open(OpenOptions options, CancellationToken cancellationToken = default);
}

public interface IHandle
{
    int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken = default);
    int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken = default);
    void Close(CancellationToken cancellationToken = default);
    FileInfo Stat(CancellationToken cancellationToken = default);

    /// <summary>Enumerates directory entries matching the supplied search pattern.</summary>
    /// <remarks>QUERY_DIRECTORY can retain and resume the enumerator across requests. Restart, reopen,
    /// and handle teardown dispose the previous enumerator.</remarks>
    IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken = default);

    /// <summary>Flushes buffered file data to backing storage when the handle supports it.</summary>
    void Flush(CancellationToken cancellationToken = default) { }

    /// <summary>Enumerates using the supplied pattern bytes, including non-UTF-8 filename bytes on Linux.</summary>
    /// <remarks>The default implementation forwards valid UTF-8 patterns to the text overload.</remarks>
    IEnumerable<FileInfo> EnumerateBytes(ReadOnlySpan<byte> pattern, CancellationToken cancellationToken = default) =>
        Utf8.IsValid(pattern) ? Enumerate(Encoding.UTF8.GetString(pattern), cancellationToken) : throw new NotSupportedException("This handle accepts only valid UTF-8 search patterns.");
}

internal interface IFileIdentity
{
    object FileIdentity { get; }
}

// A stable entry ID lets delete-on-close survive renames and reuse of the old pathname.
internal interface IRemoveAfterClose
{
    void RemoveAfterClose(CancellationToken cancellationToken);
}

/// <summary>A handle that can distinguish a short or empty read from end of file.</summary>
public interface IReadResultHandle : IHandle
{
    HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken = default);
}

/// <summary>The byte count and whether end of file was observed during the same read.</summary>
public readonly record struct HandleReadResult
{
    public int BytesRead { get; init; }
    public bool IsEndOfFile { get; init; }

    public HandleReadResult(int bytesRead, bool isEndOfFile)
    {
        BytesRead = bytesRead;
        IsEndOfFile = isEndOfFile;
    }
}

public interface IRemover
{
    void Remove(string path, CancellationToken cancellationToken = default);
}

public interface ISetInfoer
{
    void SetInfo(SetInfoRequest request, CancellationToken cancellationToken = default);
}

public interface IRenamer
{
    void Rename(string newPath, bool replaceIfExists, CancellationToken cancellationToken = default);
}

public interface IMkdirer
{
    void Mkdir(string path, CancellationToken cancellationToken = default);
}

public interface ICopier
{
    void CopyChunk(string sourcePath, long sourceOffset, long destinationOffset, long length, CancellationToken cancellationToken = default);
}

public interface IPipeProcessor
{
    /// <summary>Processes the request and returns its response.</summary>
    /// <remarks>
    /// Handles opened by <see cref="PipeBackend"/> use the request handling described by
    /// <see cref="ProcessPipeOrNull"/> and return an empty array for a null reply.
    /// </remarks>
    byte[] ProcessPipe(ReadOnlySpan<byte> input, CancellationToken cancellationToken = default);

    /// <summary>Returns the handler's response, preserving a null response when the handler supplies one.</summary>
    /// <remarks>
    /// Handles opened by <see cref="PipeBackend"/> pass a copy of nonempty input to the handler. An empty
    /// span passes an empty array to a handler registered with <see cref="PipeBackend.Register"/> and null
    /// to a handler registered with <see cref="PipeBackend.RegisterNullable"/>. The reply is the handler's
    /// own array and can share storage with the request copy.
    /// The default interface implementation forwards to <see cref="ProcessPipe"/>.
    /// </remarks>
    byte[]? ProcessPipeOrNull(ReadOnlySpan<byte> input, CancellationToken cancellationToken = default) => ProcessPipe(input, cancellationToken);
}

public sealed class ObjectNameCollisionException : IOException
{
    public ObjectNameCollisionException(string path) : base($"The path '{path}' already exists.") { }
}
