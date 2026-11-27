namespace Smb.Client;

public sealed record SmbFileStat
{
    private string _name;
    private long _endOfFile;
    private long _allocationSize;
    private FileAttributes _attributes;
    private Timestamp _creation;
    private Timestamp _access;
    private Timestamp _write;
    private Timestamp _change;

    public string Name
    {
        get => _name;
        init => _name = value;
    }

    public long EndOfFile
    {
        get => _endOfFile;
        init => _endOfFile = value;
    }

    public long AllocationSize
    {
        get => _allocationSize;
        init => _allocationSize = value;
    }

    public FileAttributes FileAttributes
    {
        get => _attributes;
        init => _attributes = value;
    }

    public DateTimeOffset CreationTime
    {
        get => _creation.Time;
        init => _creation = new Timestamp(value);
    }

    public DateTimeOffset LastAccessTime
    {
        get => _access.Time;
        init => _access = new Timestamp(value);
    }

    public DateTimeOffset LastWriteTime
    {
        get => _write.Time;
        init => _write = new Timestamp(value);
    }

    public DateTimeOffset ChangeTime
    {
        get => _change.Time;
        init => _change = new Timestamp(value);
    }

    /// <summary>Gets or initializes the creation time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long CreationTimeUnixNanoseconds
    {
        get => _creation.UnixNanoseconds;
        init => _creation = Timestamp.FromNanoseconds(value);
    }

    /// <summary>Gets or initializes the last access time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastAccessTimeUnixNanoseconds
    {
        get => _access.UnixNanoseconds;
        init => _access = Timestamp.FromNanoseconds(value);
    }

    /// <summary>Gets or initializes the last write time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long LastWriteTimeUnixNanoseconds
    {
        get => _write.UnixNanoseconds;
        init => _write = Timestamp.FromNanoseconds(value);
    }

    /// <summary>Gets or initializes the change time in signed Unix nanoseconds, including precision below a .NET tick.</summary>
    public long ChangeTimeUnixNanoseconds
    {
        get => _change.UnixNanoseconds;
        init => _change = Timestamp.FromNanoseconds(value);
    }

    /// <summary>Gets the exact local UTC offset for the creation time, or null if unavailable.</summary>
    public TimeSpan? CreationTimeExactLocalOffset => _creation.ExactLocalOffset;

    /// <summary>Gets the exact local UTC offset for the last access time, or null if unavailable.</summary>
    public TimeSpan? LastAccessTimeExactLocalOffset => _access.ExactLocalOffset;

    /// <summary>Gets the exact local UTC offset for the last write time, or null if unavailable.</summary>
    public TimeSpan? LastWriteTimeExactLocalOffset => _write.ExactLocalOffset;

    /// <summary>Gets the exact local UTC offset for the change time, or null if unavailable.</summary>
    public TimeSpan? ChangeTimeExactLocalOffset => _change.ExactLocalOffset;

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

    public SmbFileStat(
        string Name = "",
        long EndOfFile = 0,
        long AllocationSize = 0,
        FileAttributes FileAttributes = default,
        DateTimeOffset CreationTime = default,
        DateTimeOffset LastAccessTime = default,
        DateTimeOffset LastWriteTime = default,
        DateTimeOffset ChangeTime = default)
    {
        this._name = Name;
        this._endOfFile = EndOfFile;
        this._allocationSize = AllocationSize;
        this._attributes = FileAttributes;
        this._creation = new Timestamp(CreationTime);
        this._access = new Timestamp(LastAccessTime);
        this._write = new Timestamp(LastWriteTime);
        this._change = new Timestamp(ChangeTime);
    }

    /// <summary>Creates the zero-valued file metadata returned by Go's <c>new(FileStat)</c>.</summary>
    public SmbFileStat() : this(string.Empty) { }

    internal SmbFileStat(string name, long endOfFile, long allocationSize, FileAttributes fileAttributes,
        long creationTimeUnixNanoseconds, long lastAccessTimeUnixNanoseconds, long lastWriteTimeUnixNanoseconds,
        long changeTimeUnixNanoseconds, TimestampZone zone)
        : this(name, endOfFile, allocationSize, fileAttributes, default(DateTimeOffset), default, default, default)
    {
        _creation = Timestamp.FromNanoseconds(creationTimeUnixNanoseconds, zone);
        _access = Timestamp.FromNanoseconds(lastAccessTimeUnixNanoseconds, zone);
        _write = Timestamp.FromNanoseconds(lastWriteTimeUnixNanoseconds, zone);
        _change = Timestamp.FromNanoseconds(changeTimeUnixNanoseconds, zone);
    }

    public void Deconstruct(
        out string Name,
        out long EndOfFile,
        out long AllocationSize,
        out FileAttributes FileAttributes,
        out DateTimeOffset CreationTime,
        out DateTimeOffset LastAccessTime,
        out DateTimeOffset LastWriteTime,
        out DateTimeOffset ChangeTime)
    {
        Name = this.Name;
        EndOfFile = this.EndOfFile;
        AllocationSize = this.AllocationSize;
        FileAttributes = this.FileAttributes;
        CreationTime = this.CreationTime;
        LastAccessTime = this.LastAccessTime;
        LastWriteTime = this.LastWriteTime;
        ChangeTime = this.ChangeTime;
    }

    /// <summary>Copies all metadata onto this instance, including exact timestamps and their offsets.</summary>
    /// <remarks>Other references to this entry see the edits. This is a local operation.</remarks>
    public void UpdateFrom(SmbFileStat source)
    {
        ArgumentNullException.ThrowIfNull(source);
        _name = source._name;
        _endOfFile = source._endOfFile;
        _allocationSize = source._allocationSize;
        _attributes = source._attributes;
        _creation = source._creation;
        _access = source._access;
        _write = source._write;
        _change = source._change;
    }

    internal readonly record struct TimestampZone
    {
        public TimeZoneInfo LocalZone { get; init; }
        public LinuxLocalTime.OffsetSource OffsetSource { get; init; }

        public TimestampZone(TimeZoneInfo LocalZone, LinuxLocalTime.OffsetSource OffsetSource)
        {
            this.LocalZone = LocalZone;
            this.OffsetSource = OffsetSource;
        }

        public void Deconstruct(out TimeZoneInfo LocalZone, out LinuxLocalTime.OffsetSource OffsetSource)
        {
            LocalZone = this.LocalZone;
            OffsetSource = this.OffsetSource;
        }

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
        private readonly long _utcTicks;
        private readonly int _exactOffsetSeconds;
        private readonly short _offsetMinutes;
        private readonly sbyte _remainder;
        private readonly bool _hasExactOffset;

        internal DateTimeOffset Time
        {
            get
            {
                var offsetTicks = _offsetMinutes * TimeSpan.TicksPerMinute;
                return new DateTimeOffset(_utcTicks + offsetTicks, new TimeSpan(offsetTicks));
            }
        }

        internal long UnixNanoseconds => ClientFiletime.ToUnixNanoseconds(_utcTicks) + _remainder;

        internal TimeSpan? ExactLocalOffset => _hasExactOffset ? TimeSpan.FromSeconds(_exactOffsetSeconds) : null;

        internal Timestamp(DateTimeOffset time, sbyte remainder = 0, int? exactOffsetSeconds = null)
        {
            _utcTicks = time.UtcTicks;
            _offsetMinutes = (short)(time.Offset.Ticks / TimeSpan.TicksPerMinute);
            _remainder = remainder;
            _exactOffsetSeconds = exactOffsetSeconds.GetValueOrDefault();
            _hasExactOffset = exactOffsetSeconds.HasValue;
        }

        // DateTimeOffset compares instants. Local offset provenance is presentation metadata as well.
        public bool Equals(Timestamp other) => _utcTicks == other._utcTicks && _remainder == other._remainder;

        public override int GetHashCode() => HashCode.Combine(_utcTicks, _remainder);

        internal static Timestamp FromNanoseconds(long value) => FromNanoseconds(value, TimestampZone.Capture());

        internal static Timestamp FromNanoseconds(long value, TimestampZone zone) =>
            new Timestamp(ClientFiletime.ToDateTimeOffset(value, zone.LocalZone), (sbyte)(value % 100), zone.OffsetSource switch
            {
                LinuxLocalTime.OffsetSource.Utc => 0,
                LinuxLocalTime.OffsetSource.Libc => LinuxLocalTime.GetUtcOffsetSeconds(value),
                _ => null
            });
    }
}

public sealed record SmbFileSystemInfo : ISmbFileSystemInfo
{
    public ulong BlockSize { get; init; }
    public ulong FragmentSize { get; init; }
    public ulong TotalBlockCount { get; init; }
    public ulong FreeBlockCount { get; init; }
    public ulong AvailableBlockCount { get; init; }

    public SmbFileSystemInfo(
        ulong BlockSize,
        ulong FragmentSize,
        ulong TotalBlockCount,
        ulong FreeBlockCount,
        ulong AvailableBlockCount)
    {
        this.BlockSize = BlockSize;
        this.FragmentSize = FragmentSize;
        this.TotalBlockCount = TotalBlockCount;
        this.FreeBlockCount = FreeBlockCount;
        this.AvailableBlockCount = AvailableBlockCount;
    }

    public void Deconstruct(
        out ulong BlockSize,
        out ulong FragmentSize,
        out ulong TotalBlockCount,
        out ulong FreeBlockCount,
        out ulong AvailableBlockCount)
    {
        BlockSize = this.BlockSize;
        FragmentSize = this.FragmentSize;
        TotalBlockCount = this.TotalBlockCount;
        FreeBlockCount = this.FreeBlockCount;
        AvailableBlockCount = this.AvailableBlockCount;
    }
}
