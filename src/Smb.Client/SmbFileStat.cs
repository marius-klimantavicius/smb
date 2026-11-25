using static Smb.Client.ClientWire;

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
    public long Size => EndOfFile;
    public DateTimeOffset ModificationTime => LastWriteTime;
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

    internal static SmbFileStat FromTimeFields(string name, long eof, long allocation, uint attributes,
        ReadOnlySpan<byte> time) => new(name, eof, allocation, (FileAttributes)attributes,
            DecodeTime(time), DecodeTime(time[8..]), DecodeTime(time[16..]), DecodeTime(time[24..]));

    private static DateTimeOffset DecodeTime(ReadOnlySpan<byte> time)
    {
        const long unixFileTime = 116_444_736_000_000_000;
        long nanoseconds = unchecked(((long)U64(time) - unixFileTime) * 100);
        return DateTimeOffset.UnixEpoch.AddTicks(nanoseconds / 100);
    }
}

public sealed record SmbFileSystemInfo(
    ulong BlockSize,
    ulong FragmentSize,
    ulong TotalBlockCount,
    ulong FreeBlockCount,
    ulong AvailableBlockCount);
