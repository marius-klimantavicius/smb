namespace Smb.Server.Vfs;

public interface IShare
{
    string Name { get; }
    IBackend Backend { get; }
}

public sealed record DiskShare(string Name, IBackend Backend) : IShare;

public enum CreateDisposition : uint
{
    Supersede,
    Open,
    Create,
    OpenIf,
    Overwrite,
    OverwriteIf
}

public sealed record OpenOptions(string Path, uint Disposition, bool CreateDir = false, bool Append = false)
{
    public OpenOptions(string path, CreateDisposition disposition, bool createDir = false, bool append = false)
        : this(path, (uint)disposition, createDir, append)
    {
    }
}

public sealed record FileInfo(
    string Name,
    long Size,
    bool IsDir,
    uint Attributes,
    DateTimeOffset CreationTime,
    DateTimeOffset LastAccess,
    DateTimeOffset LastWrite,
    DateTimeOffset ChangeTime);

public sealed record SetInfoRequest
{
    public DateTimeOffset? CreationTime { get; init; }
    public DateTimeOffset? LastAccessTime { get; init; }
    public DateTimeOffset? LastWriteTime { get; init; }
    public DateTimeOffset? ChangeTime { get; init; }
    public uint? Attributes { get; init; }
    public long? EndOfFile { get; init; }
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
    IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken = default);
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
    void CopyChunk(string sourcePath, long sourceOffset, long destinationOffset, long length,
        CancellationToken cancellationToken = default);
}

public interface IPipeProcessor
{
    byte[] ProcessPipe(ReadOnlySpan<byte> input, CancellationToken cancellationToken = default);
}

public sealed class ObjectNameCollisionException(string path) : IOException($"The path '{path}' already exists.");
