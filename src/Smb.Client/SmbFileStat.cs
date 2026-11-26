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
    private Timestamp creation = new(CreationTime);
    private Timestamp access = new(LastAccessTime);
    private Timestamp write = new(LastWriteTime);
    private Timestamp change = new(ChangeTime);

    /// <summary>Creates the zero-valued file metadata returned by Go's <c>new(FileStat)</c>.</summary>
    public SmbFileStat() : this(string.Empty) { }

    internal SmbFileStat(string name, long endOfFile, long allocationSize, FileAttributes fileAttributes,
        long creationTimeUnixNanoseconds, long lastAccessTimeUnixNanoseconds, long lastWriteTimeUnixNanoseconds,
        long changeTimeUnixNanoseconds)
        : this(name, endOfFile, allocationSize, fileAttributes, default(DateTimeOffset), default, default, default)
    {
        TimeZoneInfo zone = TimeZoneInfo.Local;
        bool captureExactOffset = LinuxLocalTime.TryMatchLocalZone(zone);
        creation = Timestamp.FromNanoseconds(creationTimeUnixNanoseconds, zone, captureExactOffset);
        access = Timestamp.FromNanoseconds(lastAccessTimeUnixNanoseconds, zone, captureExactOffset);
        write = Timestamp.FromNanoseconds(lastWriteTimeUnixNanoseconds, zone, captureExactOffset);
        change = Timestamp.FromNanoseconds(changeTimeUnixNanoseconds, zone, captureExactOffset);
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
        get => creation.Time;
        init => creation = new(value);
    }

    public DateTimeOffset LastAccessTime
    {
        get => access.Time;
        init => access = new(value);
    }

    public DateTimeOffset LastWriteTime
    {
        get => write.Time;
        init => write = new(value);
    }

    public DateTimeOffset ChangeTime
    {
        get => change.Time;
        init => change = new(value);
    }

    /// <summary>Gets or initializes the creation time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long CreationTimeUnixNanoseconds
    {
        get => creation.UnixNanoseconds;
        init => creation = Timestamp.FromNanoseconds(value);
    }

    /// <summary>Gets or initializes the last access time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastAccessTimeUnixNanoseconds
    {
        get => access.UnixNanoseconds;
        init => access = Timestamp.FromNanoseconds(value);
    }

    /// <summary>Gets or initializes the last write time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastWriteTimeUnixNanoseconds
    {
        get => write.UnixNanoseconds;
        init => write = Timestamp.FromNanoseconds(value);
    }

    /// <summary>Gets or initializes the change time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long ChangeTimeUnixNanoseconds
    {
        get => change.UnixNanoseconds;
        init => change = Timestamp.FromNanoseconds(value);
    }

    /// <summary>Gets the exact local UTC offset for the creation time, or null if unavailable.</summary>
    public TimeSpan? CreationTimeExactLocalOffset => creation.ExactLocalOffset;

    /// <summary>Gets the exact local UTC offset for the last access time, or null if unavailable.</summary>
    public TimeSpan? LastAccessTimeExactLocalOffset => access.ExactLocalOffset;

    /// <summary>Gets the exact local UTC offset for the last write time, or null if unavailable.</summary>
    public TimeSpan? LastWriteTimeExactLocalOffset => write.ExactLocalOffset;

    /// <summary>Gets the exact local UTC offset for the change time, or null if unavailable.</summary>
    public TimeSpan? ChangeTimeExactLocalOffset => change.ExactLocalOffset;

    private readonly record struct Timestamp(DateTimeOffset Time, sbyte Remainder = 0, TimeSpan? ExactLocalOffset = null)
    {
        internal long UnixNanoseconds => ClientFiletime.ToUnixNanoseconds(Time) + Remainder;

        internal static Timestamp FromNanoseconds(long value)
        {
            TimeZoneInfo zone = TimeZoneInfo.Local;
            return FromNanoseconds(value, zone, LinuxLocalTime.TryMatchLocalZone(zone));
        }

        internal static Timestamp FromNanoseconds(long value, TimeZoneInfo zone, bool captureExactOffset) =>
            new(ClientFiletime.ToDateTimeOffset(value, zone), (sbyte)(value % 100),
                captureExactOffset ? LinuxLocalTime.GetUtcOffset(value) : null);

        // DateTimeOffset compares instants. Local offset provenance is presentation metadata as well.
        public bool Equals(Timestamp other) => Time == other.Time && Remainder == other.Remainder;

        public override int GetHashCode() => HashCode.Combine(Time, Remainder);
    }

    /// <summary>Copies all metadata onto this instance, including exact timestamps and their offsets.</summary>
    /// <remarks>Other references to this entry see the edits. This is a local operation.</remarks>
    public void UpdateFrom(SmbFileStat source)
    {
        ArgumentNullException.ThrowIfNull(source);
        name = source.name;
        endOfFile = source.endOfFile;
        allocationSize = source.allocationSize;
        attributes = source.attributes;
        creation = source.creation;
        access = source.access;
        write = source.write;
        change = source.change;
    }

    public long Size => EndOfFile;
    public DateTimeOffset ModificationTime => LastWriteTime;
    public long ModificationTimeUnixNanoseconds => LastWriteTimeUnixNanoseconds;

    /// <summary>Gets the exact local UTC offset for the modification time, or null if unavailable.</summary>
    public TimeSpan? ModificationTimeExactLocalOffset => LastWriteTimeExactLocalOffset;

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
