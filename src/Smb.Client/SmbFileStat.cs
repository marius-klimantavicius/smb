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
        : this(name, endOfFile, allocationSize, fileAttributes, default(DateTimeOffset), default, default, default)
    {
        CreationTimeUnixNanoseconds = creationTimeUnixNanoseconds;
        LastAccessTimeUnixNanoseconds = lastAccessTimeUnixNanoseconds;
        LastWriteTimeUnixNanoseconds = lastWriteTimeUnixNanoseconds;
        ChangeTimeUnixNanoseconds = changeTimeUnixNanoseconds;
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

    /// <summary>Gets or initializes the creation time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long CreationTimeUnixNanoseconds
    {
        get => ClientFiletime.ToUnixNanoseconds(CreationTime) + creationTimeRemainder;
        init
        {
            CreationTime = ClientFiletime.ToDateTimeOffset(value);
            creationTimeRemainder = (sbyte)(value % 100);
        }
    }

    /// <summary>Gets or initializes the last access time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastAccessTimeUnixNanoseconds
    {
        get => ClientFiletime.ToUnixNanoseconds(LastAccessTime) + lastAccessTimeRemainder;
        init
        {
            LastAccessTime = ClientFiletime.ToDateTimeOffset(value);
            lastAccessTimeRemainder = (sbyte)(value % 100);
        }
    }

    /// <summary>Gets or initializes the last write time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastWriteTimeUnixNanoseconds
    {
        get => ClientFiletime.ToUnixNanoseconds(LastWriteTime) + lastWriteTimeRemainder;
        init
        {
            LastWriteTime = ClientFiletime.ToDateTimeOffset(value);
            lastWriteTimeRemainder = (sbyte)(value % 100);
        }
    }

    /// <summary>Gets or initializes the change time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long ChangeTimeUnixNanoseconds
    {
        get => ClientFiletime.ToUnixNanoseconds(ChangeTime) + changeTimeRemainder;
        init
        {
            ChangeTime = ClientFiletime.ToDateTimeOffset(value);
            changeTimeRemainder = (sbyte)(value % 100);
        }
    }

    public long Size => EndOfFile;
    public DateTimeOffset ModificationTime => LastWriteTime;
    public long ModificationTimeUnixNanoseconds => LastWriteTimeUnixNanoseconds;
    public bool IsDirectory => (FileAttributes & FileAttributes.Directory) != 0;
    public bool IsSymbolicLink => (FileAttributes & FileAttributes.ReparsePoint) != 0;

    /// <summary>Gets the Unix permission bits as a <see cref="UnixFileMode"/> value.</summary>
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

    /// <summary>Gets the permissions and type bits in Go's <c>os.FileMode</c> format.</summary>
    /// <remarks>The directory bit (0x80000000) and symbolic link bit (0x08000000) can both be set.</remarks>
    public uint GoFileMode => (uint)Mode |
        (IsDirectory ? 0x8000_0000U : 0U) |
        (IsSymbolicLink ? 0x0800_0000U : 0U);
}

public sealed record SmbFileSystemInfo(
    ulong BlockSize,
    ulong FragmentSize,
    ulong TotalBlockCount,
    ulong FreeBlockCount,
    ulong AvailableBlockCount) : ISmbFileSystemInfo;
