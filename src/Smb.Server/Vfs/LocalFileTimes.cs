using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Smb.Wire;

namespace Smb.Server.Vfs;

internal static class LocalFileTimes
{
    private const long NanosecondsPerSecond = 1_000_000_000;

    public static void Set(string path, SafeFileHandle? handle, bool directory, SetInfoRequest request)
    {
        bool useUnixTimes = Environment.Is64BitProcess && (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS());
        if (!useUnixTimes && request.CreationTimestamp is null && request.LastAccessTimestamp is null &&
            request.LastWriteTimestamp is null)
        {
            var modified = handle is null ? DateTime.UtcNow : File.GetLastWriteTimeUtc(handle);
            SetPathTimes(path, directory, request.LastAccessTime?.UtcDateTime ?? modified,
                request.LastWriteTime?.UtcDateTime ?? modified);
            return;
        }

        // Go defaults both times to descriptor mtime, or to the current time after Close.
        FiletimeTimestamp modifiedTime = default;
        if ((request.LastAccessTimestamp is null && request.LastAccessTime is null) ||
            (request.LastWriteTimestamp is null && request.LastWriteTime is null))
            modifiedTime = handle is null ? FromDateTimeOffset(DateTimeOffset.UtcNow) : ReadModifiedTime(handle);

        var access = Resolve(request.LastAccessTimestamp, request.LastAccessTime, modifiedTime);
        var write = Resolve(request.LastWriteTimestamp, request.LastWriteTime, modifiedTime);
        if (useUnixTimes)
        {
            SetUnixTimes(path, access, write);
            return;
        }

        SetPathTimes(path, directory, access?.ToDateTimeOffset().UtcDateTime, write?.ToDateTimeOffset().UtcDateTime);
    }

    private static void SetPathTimes(string path, bool directory, DateTime? access, DateTime? write)
    {
        if (directory)
        {
            if (access is { } atime)
                Directory.SetLastAccessTimeUtc(path, atime);
            if (write is { } mtime)
                Directory.SetLastWriteTimeUtc(path, mtime);
            return;
        }

        if (access is { } fileAccess)
            File.SetLastAccessTimeUtc(path, fileAccess);
        if (write is { } fileWrite)
            File.SetLastWriteTimeUtc(path, fileWrite);
    }

    private static FiletimeTimestamp? Resolve(FiletimeTimestamp? exact, DateTimeOffset? legacy, FiletimeTimestamp modifiedTime)
    {
        if (exact is null && legacy is { } time)
            return FromDateTimeOffset(time);

        var timestamp = exact ?? modifiedTime;
        if (timestamp.IsZero)
            return null;

        // Go's os.Chtimes converts through the signed 64-bit result of time.UnixNano.
        long nanos = unchecked(timestamp.UnixSeconds * NanosecondsPerSecond + timestamp.Nanoseconds);
        if (OperatingSystem.IsWindows())
            nanos = nanos / 100 * 100; // Go's Windows syscall truncates signed Unix nanos toward zero.

        (long seconds, long remainder) = Math.DivRem(nanos, NanosecondsPerSecond);
        if (remainder < 0)
        {
            seconds--;
            remainder += NanosecondsPerSecond;
        }
        return new FiletimeTimestamp(seconds, (int)remainder);
    }

    internal static FiletimeTimestamp FromDateTimeOffset(DateTimeOffset time) =>
        new(time.ToUnixTimeSeconds(), (int)(time.UtcTicks % TimeSpan.TicksPerSecond) * 100);

    internal static FiletimeTimestamp ReadModifiedTime(SafeFileHandle handle)
    {
        // Reading through DateTimeOffset would lose sub-tick precision when copying mtime.
        if (OperatingSystem.IsLinux())
        {
            const int atEmptyPath = 0x1000;
            const uint statxMtime = 0x40;
            try
            {
                if (Statx(handle, "", atEmptyPath, statxMtime, out var stat) == 0 && (stat.Mask & statxMtime) != 0)
                    return new(stat.ModifiedSeconds, (int)stat.ModifiedNanoseconds);
            }
            catch (EntryPointNotFoundException) { } // Older libc versions may lack statx.
        }
        else if (OperatingSystem.IsMacOS())
        {
            int result = RuntimeInformation.ProcessArchitecture == Architecture.X64
                ? FStatDarwinX64(handle, out var stat)
                : FStatDarwinArm64(handle, out stat);
            if (result == 0)
                return new(stat.Modified.Seconds, (int)stat.Modified.Nanoseconds);
        }

        return FromDateTimeOffset(File.GetLastWriteTimeUtc(handle));
    }

    private static void SetUnixTimes(string path, FiletimeTimestamp? access, FiletimeTimestamp? write)
    {
        bool linux = OperatingSystem.IsLinux();
        int atCurrentDirectory = linux ? -100 : -2;
        int noFollow = linux ? 0x100 : 0x20;
        int omit = linux ? 0x3ffffffe : -2;
        var times = new FileTimes(
            access is { } atime ? new(atime.UnixSeconds, atime.Nanoseconds) : new(0, omit),
            write is { } mtime ? new(mtime.UnixSeconds, mtime.Nanoseconds) : new(0, omit));
        if (Utimensat(atCurrentDirectory, path, in times, noFollow) == 0)
            return;

        int error = Marshal.GetLastPInvokeError();
        if (error == 2)
            throw new FileNotFoundException(null, path);
        var inner = new Win32Exception(error);
        if (error is 1 or 13)
            throw new UnauthorizedAccessException(inner.Message, inner);
        throw new IOException(inner.Message, inner);
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct Timespec(long Seconds, long Nanoseconds);

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct FileTimes(Timespec Access, Timespec Modified);

    // The Linux statx buffer has a fixed layout across supported Linux ABIs.
    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct LinuxStatx
    {
        [FieldOffset(0)] public uint Mask;
        [FieldOffset(0x70)] public long ModifiedSeconds;
        [FieldOffset(0x78)] public uint ModifiedNanoseconds;
    }

    // Darwin's 64-bit inode layout is shared by x64 and arm64.
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct DarwinStat
    {
        [FieldOffset(48)] public Timespec Modified;
    }

    [DllImport("libc", EntryPoint = "statx")]
    private static extern int Statx(SafeFileHandle handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        int flags, uint mask, out LinuxStatx result);

    [DllImport("libc", EntryPoint = "fstat$INODE64")]
    private static extern int FStatDarwinX64(SafeFileHandle handle, out DarwinStat stat);

    [DllImport("libc", EntryPoint = "fstat")]
    private static extern int FStatDarwinArm64(SafeFileHandle handle, out DarwinStat stat);

    [DllImport("libc", EntryPoint = "utimensat", SetLastError = true)]
    private static extern int Utimensat(int descriptor, [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        in FileTimes times, int flags);
}
