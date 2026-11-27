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
    private Timestamp creation = new Timestamp(CreationTime);
    private Timestamp access = new Timestamp(LastAccessTime);
    private Timestamp write = new Timestamp(LastWriteTime);
    private Timestamp change = new Timestamp(ChangeTime);

    /// <summary>Creates the zero-valued file metadata returned by Go's <c>new(FileStat)</c>.</summary>
    public SmbFileStat() : this(string.Empty) { }

    internal SmbFileStat(string name, long endOfFile, long allocationSize, FileAttributes fileAttributes,
        long creationTimeUnixNanoseconds, long lastAccessTimeUnixNanoseconds, long lastWriteTimeUnixNanoseconds,
        long changeTimeUnixNanoseconds, TimestampZone zone)
        : this(name, endOfFile, allocationSize, fileAttributes, default(DateTimeOffset), default, default, default)
    {
        creation = Timestamp.FromNanoseconds(creationTimeUnixNanoseconds, zone);
        access = Timestamp.FromNanoseconds(lastAccessTimeUnixNanoseconds, zone);
        write = Timestamp.FromNanoseconds(lastWriteTimeUnixNanoseconds, zone);
        change = Timestamp.FromNanoseconds(changeTimeUnixNanoseconds, zone);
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
        init => creation = new Timestamp(value);
    }

    public DateTimeOffset LastAccessTime
    {
        get => access.Time;
        init => access = new Timestamp(value);
    }

    public DateTimeOffset LastWriteTime
    {
        get => write.Time;
        init => write = new Timestamp(value);
    }

    public DateTimeOffset ChangeTime
    {
        get => change.Time;
        init => change = new Timestamp(value);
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

    internal readonly record struct TimestampZone(TimeZoneInfo LocalZone, LinuxLocalTime.OffsetSource OffsetSource)
    {
        internal static TimestampZone Capture()
        {
            var zone = TimeZoneInfo.Local;
            return new TimestampZone(zone, LinuxLocalTime.MatchLocalZone(zone));
        }
    }

    // A DateTimeOffset consists of UTC ticks and a whole-minute offset. Store those
    // alongside the sub-tick remainder and the optional TZif offset in one value.
    private readonly record struct Timestamp
    {
        private readonly long utcTicks;
        private readonly int exactOffsetSeconds;
        private readonly short offsetMinutes;
        private readonly sbyte remainder;
        private readonly bool hasExactOffset;

        internal Timestamp(DateTimeOffset time, sbyte remainder = 0, int? exactOffsetSeconds = null)
        {
            utcTicks = time.UtcTicks;
            offsetMinutes = (short)(time.Offset.Ticks / TimeSpan.TicksPerMinute);
            this.remainder = remainder;
            this.exactOffsetSeconds = exactOffsetSeconds.GetValueOrDefault();
            hasExactOffset = exactOffsetSeconds.HasValue;
        }

        internal DateTimeOffset Time
        {
            get
            {
                var offsetTicks = offsetMinutes * TimeSpan.TicksPerMinute;
                return new DateTimeOffset(utcTicks + offsetTicks, new TimeSpan(offsetTicks));
            }
        }

        internal long UnixNanoseconds => ClientFiletime.ToUnixNanoseconds(utcTicks) + remainder;

        internal TimeSpan? ExactLocalOffset => hasExactOffset ? TimeSpan.FromSeconds(exactOffsetSeconds) : null;

        internal static Timestamp FromNanoseconds(long value) => FromNanoseconds(value, TimestampZone.Capture());

        internal static Timestamp FromNanoseconds(long value, TimestampZone zone) =>
            new Timestamp(ClientFiletime.ToDateTimeOffset(value, zone.LocalZone), (sbyte)(value % 100), zone.OffsetSource switch
            {
                LinuxLocalTime.OffsetSource.Utc => 0,
                LinuxLocalTime.OffsetSource.Libc => LinuxLocalTime.GetUtcOffsetSeconds(value),
                _ => null
            });

        // DateTimeOffset compares instants. Local offset provenance is presentation metadata as well.
        public bool Equals(Timestamp other) => utcTicks == other.utcTicks && remainder == other.remainder;

        public override int GetHashCode() => HashCode.Combine(utcTicks, remainder);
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
            var mode = read;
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
