namespace Smb.Client;

public sealed record SmbFileStat(
    string Name,
    long EndOfFile,
    long AllocationSize,
    FileAttributes FileAttributes,
    DateTimeOffset CreationTime,
    DateTimeOffset LastAccessTime,
    DateTimeOffset LastWriteTime,
    DateTimeOffset ChangeTime)
{
    private long creationTimeUnixNanoseconds = ClientFiletime.ToUnixNanoseconds(CreationTime);
    private long lastAccessTimeUnixNanoseconds = ClientFiletime.ToUnixNanoseconds(LastAccessTime);
    private long lastWriteTimeUnixNanoseconds = ClientFiletime.ToUnixNanoseconds(LastWriteTime);
    private long changeTimeUnixNanoseconds = ClientFiletime.ToUnixNanoseconds(ChangeTime);

    internal SmbFileStat(string name, long endOfFile, long allocationSize, FileAttributes fileAttributes,
        long creationTimeUnixNanoseconds, long lastAccessTimeUnixNanoseconds, long lastWriteTimeUnixNanoseconds,
        long changeTimeUnixNanoseconds)
        : this(name, endOfFile, allocationSize, fileAttributes, ClientFiletime.ToDateTimeOffset(creationTimeUnixNanoseconds),
            ClientFiletime.ToDateTimeOffset(lastAccessTimeUnixNanoseconds),
            ClientFiletime.ToDateTimeOffset(lastWriteTimeUnixNanoseconds),
            ClientFiletime.ToDateTimeOffset(changeTimeUnixNanoseconds))
    {
        this.creationTimeUnixNanoseconds = creationTimeUnixNanoseconds;
        this.lastAccessTimeUnixNanoseconds = lastAccessTimeUnixNanoseconds;
        this.lastWriteTimeUnixNanoseconds = lastWriteTimeUnixNanoseconds;
        this.changeTimeUnixNanoseconds = changeTimeUnixNanoseconds;
    }

    public DateTimeOffset CreationTime
    {
        get;
        init
        {
            field = value;
            creationTimeUnixNanoseconds = ClientFiletime.ToUnixNanoseconds(value);
        }
    } = CreationTime;

    public DateTimeOffset LastAccessTime
    {
        get;
        init
        {
            field = value;
            lastAccessTimeUnixNanoseconds = ClientFiletime.ToUnixNanoseconds(value);
        }
    } = LastAccessTime;

    public DateTimeOffset LastWriteTime
    {
        get;
        init
        {
            field = value;
            lastWriteTimeUnixNanoseconds = ClientFiletime.ToUnixNanoseconds(value);
        }
    } = LastWriteTime;

    public DateTimeOffset ChangeTime
    {
        get;
        init
        {
            field = value;
            changeTimeUnixNanoseconds = ClientFiletime.ToUnixNanoseconds(value);
        }
    } = ChangeTime;

    /// <summary>Gets the creation time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long CreationTimeUnixNanoseconds => creationTimeUnixNanoseconds;

    /// <summary>Gets the last access time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastAccessTimeUnixNanoseconds => lastAccessTimeUnixNanoseconds;

    /// <summary>Gets the last write time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastWriteTimeUnixNanoseconds => lastWriteTimeUnixNanoseconds;

    /// <summary>Gets the change time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long ChangeTimeUnixNanoseconds => changeTimeUnixNanoseconds;

    public long Size => EndOfFile;
    public DateTimeOffset ModificationTime => LastWriteTime;
    public long ModificationTimeUnixNanoseconds => LastWriteTimeUnixNanoseconds;
    public bool IsDirectory => (FileAttributes & FileAttributes.Directory) != 0;
    public bool IsSymbolicLink => (FileAttributes & FileAttributes.ReparsePoint) != 0;

    public UnixFileMode Mode
    {
        get
        {
            const UnixFileMode read = UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
            const UnixFileMode write = UnixFileMode.UserWrite | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
            const UnixFileMode execute = UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute;
            UnixFileMode mode = read;
            if ((FileAttributes & FileAttributes.ReadOnly) == 0)
                mode |= write;
            if (IsDirectory)
                mode |= execute;
            return mode;
        }
    }
}

public sealed record SmbFileSystemInfo(
    ulong BlockSize,
    ulong FragmentSize,
    ulong TotalBlockCount,
    ulong FreeBlockCount,
    ulong AvailableBlockCount);
