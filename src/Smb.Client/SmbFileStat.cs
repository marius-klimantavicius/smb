namespace Smb.Client;

public sealed record SmbFileStat(
    string Name = "",
    long EndOfFile = 0,
    long AllocationSize = 0,
    FileAttributes FileAttributes = default,
    DateTimeOffset CreationTime = default,
    DateTimeOffset LastAccessTime = default,
    DateTimeOffset LastWriteTime = default,
    DateTimeOffset ChangeTime = default)
{
    private string name = Name;
    private long endOfFile = EndOfFile;
    private long allocationSize = AllocationSize;
    private FileAttributes attributes = FileAttributes;
    private DateTimeOffset creation = CreationTime;
    private DateTimeOffset access = LastAccessTime;
    private DateTimeOffset write = LastWriteTime;
    private DateTimeOffset change = ChangeTime;

    // Store only the signed sub-tick remainder for each timestamp.
    private sbyte creationRemainder;
    private sbyte accessRemainder;
    private sbyte writeRemainder;
    private sbyte changeRemainder;

    /// <summary>Creates the zero-valued file metadata returned by Go's <c>new(FileStat)</c>.</summary>
    public SmbFileStat() : this(string.Empty) { }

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

    public string Name
    {
        get => name;
        init => name = value;
    }

    public long EndOfFile
    {
        get => endOfFile;
        init => endOfFile = value;
    }

    public long AllocationSize
    {
        get => allocationSize;
        init => allocationSize = value;
    }

    public FileAttributes FileAttributes
    {
        get => attributes;
        init => attributes = value;
    }

    public DateTimeOffset CreationTime
    {
        get => creation;
        init => (creation, creationRemainder) = (value, 0);
    }

    public DateTimeOffset LastAccessTime
    {
        get => access;
        init => (access, accessRemainder) = (value, 0);
    }

    public DateTimeOffset LastWriteTime
    {
        get => write;
        init => (write, writeRemainder) = (value, 0);
    }

    public DateTimeOffset ChangeTime
    {
        get => change;
        init => (change, changeRemainder) = (value, 0);
    }

    /// <summary>Gets or initializes the creation time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long CreationTimeUnixNanoseconds
    {
        get => ClientFiletime.ToUnixNanoseconds(creation) + creationRemainder;
        init => (creation, creationRemainder) = FromNanoseconds(value);
    }

    /// <summary>Gets or initializes the last access time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastAccessTimeUnixNanoseconds
    {
        get => ClientFiletime.ToUnixNanoseconds(access) + accessRemainder;
        init => (access, accessRemainder) = FromNanoseconds(value);
    }

    /// <summary>Gets or initializes the last write time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastWriteTimeUnixNanoseconds
    {
        get => ClientFiletime.ToUnixNanoseconds(write) + writeRemainder;
        init => (write, writeRemainder) = FromNanoseconds(value);
    }

    /// <summary>Gets or initializes the change time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long ChangeTimeUnixNanoseconds
    {
        get => ClientFiletime.ToUnixNanoseconds(change) + changeRemainder;
        init => (change, changeRemainder) = FromNanoseconds(value);
    }

    private static (DateTimeOffset Time, sbyte Remainder) FromNanoseconds(long value) =>
        (ClientFiletime.ToDateTimeOffset(value), (sbyte)(value % 100));

    /// <summary>Copies all metadata onto this instance, including exact timestamps and their offsets.</summary>
    /// <remarks>Other references to this entry see the edits. This is a local operation.</remarks>
    public void UpdateFrom(SmbFileStat source)
    {
        ArgumentNullException.ThrowIfNull(source);
        name = source.name;
        endOfFile = source.endOfFile;
        allocationSize = source.allocationSize;
        attributes = source.attributes;
        (creation, creationRemainder) = (source.creation, source.creationRemainder);
        (access, accessRemainder) = (source.access, source.accessRemainder);
        (write, writeRemainder) = (source.write, source.writeRemainder);
        (change, changeRemainder) = (source.change, source.changeRemainder);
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
    public uint GoFileMode => (uint)Mode | GoFileType;

    /// <summary>Gets the type bits returned by Go’s directory entry Type method.</summary>
    public uint GoFileType =>
        (IsDirectory ? 0x8000_0000U : 0U) |
        (IsSymbolicLink ? 0x0800_0000U : 0U);
}

public sealed record SmbFileSystemInfo(
    ulong BlockSize,
    ulong FragmentSize,
    ulong TotalBlockCount,
    ulong FreeBlockCount,
    ulong AvailableBlockCount) : ISmbFileSystemInfo;
