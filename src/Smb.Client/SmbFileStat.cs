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
    // Each DateTimeOffset already stores whole 100 ns ticks. Keep only the signed remainder.
    private sbyte creationTimeRemainder;
    private sbyte lastAccessTimeRemainder;
    private sbyte lastWriteTimeRemainder;
    private sbyte changeTimeRemainder;

    internal SmbFileStat(string name, long endOfFile, long allocationSize, FileAttributes fileAttributes,
        long creationTimeUnixNanoseconds, long lastAccessTimeUnixNanoseconds, long lastWriteTimeUnixNanoseconds,
        long changeTimeUnixNanoseconds)
        : this(name, endOfFile, allocationSize, fileAttributes, ClientFiletime.ToDateTimeOffset(creationTimeUnixNanoseconds),
            ClientFiletime.ToDateTimeOffset(lastAccessTimeUnixNanoseconds),
            ClientFiletime.ToDateTimeOffset(lastWriteTimeUnixNanoseconds),
            ClientFiletime.ToDateTimeOffset(changeTimeUnixNanoseconds))
    {
        creationTimeRemainder = (sbyte)(creationTimeUnixNanoseconds % 100);
        lastAccessTimeRemainder = (sbyte)(lastAccessTimeUnixNanoseconds % 100);
        lastWriteTimeRemainder = (sbyte)(lastWriteTimeUnixNanoseconds % 100);
        changeTimeRemainder = (sbyte)(changeTimeUnixNanoseconds % 100);
    }

    public DateTimeOffset CreationTime
    {
        get;
        init
        {
            field = value;
            creationTimeRemainder = 0;
        }
    } = CreationTime;

    public DateTimeOffset LastAccessTime
    {
        get;
        init
        {
            field = value;
            lastAccessTimeRemainder = 0;
        }
    } = LastAccessTime;

    public DateTimeOffset LastWriteTime
    {
        get;
        init
        {
            field = value;
            lastWriteTimeRemainder = 0;
        }
    } = LastWriteTime;

    public DateTimeOffset ChangeTime
    {
        get;
        init
        {
            field = value;
            changeTimeRemainder = 0;
        }
    } = ChangeTime;

    /// <summary>Gets the creation time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long CreationTimeUnixNanoseconds => ClientFiletime.ToUnixNanoseconds(CreationTime) + creationTimeRemainder;

    /// <summary>Gets the last access time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastAccessTimeUnixNanoseconds => ClientFiletime.ToUnixNanoseconds(LastAccessTime) + lastAccessTimeRemainder;

    /// <summary>Gets the last write time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastWriteTimeUnixNanoseconds => ClientFiletime.ToUnixNanoseconds(LastWriteTime) + lastWriteTimeRemainder;

    /// <summary>Gets the change time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long ChangeTimeUnixNanoseconds => ClientFiletime.ToUnixNanoseconds(ChangeTime) + changeTimeRemainder;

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
    ulong AvailableBlockCount) : ISmbFileSystemInfo;
