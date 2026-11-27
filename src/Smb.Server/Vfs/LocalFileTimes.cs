using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Smb.Wire;

namespace Smb.Server.Vfs;

internal static class LocalFileTimes
{
    public static void Set(string path, SafeFileHandle? handle, bool directory, SetInfoRequest request)
    {
        // Go defaults both times to descriptor mtime, or to the current time after Close.
        FiletimeTimestamp modifiedTime = default;
        if ((request.LastAccessTimestamp is null && request.LastAccessTime is null) ||
            (request.LastWriteTimestamp is null && request.LastWriteTime is null))
            modifiedTime = handle is null ? FromDateTimeOffset(DateTimeOffset.UtcNow) : ReadModifiedTime(handle);

        var access = Resolve(request.LastAccessTimestamp, request.LastAccessTime, modifiedTime);
        var write = Resolve(request.LastWriteTimestamp, request.LastWriteTime, modifiedTime);
        if (Environment.Is64BitProcess && (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()))
        {
            SetUnixTimes(path, access, write);
            return;
        }

        SetPathTimes(path, directory, access?.ToDateTimeOffset().UtcDateTime, write?.ToDateTimeOffset().UtcDateTime);
    }

    internal static FiletimeTimestamp FromDateTimeOffset(DateTimeOffset time) => new FiletimeTimestamp(time.ToUnixTimeSeconds(), (int)(time.UtcTicks % TimeSpan.TicksPerSecond) * 100);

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
                    return new FiletimeTimestamp(stat.ModifiedSeconds, (int)stat.ModifiedNanoseconds);
            }
            catch (EntryPointNotFoundException) { } // Older libc versions may lack statx.
        }
        else if (OperatingSystem.IsMacOS())
        {
            var result = RuntimeInformation.ProcessArchitecture == Architecture.X64
                ? FStatDarwinX64(handle, out var stat)
                : FStatDarwinArm64(handle, out stat);
            if (result == 0)
                return new FiletimeTimestamp(stat.Modified.Seconds, (int)stat.Modified.Nanoseconds);
        }

        return FromDateTimeOffset(File.GetLastWriteTimeUtc(handle));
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
        var timestamp = (exact ?? (legacy is { } time ? FromDateTimeOffset(time) : modifiedTime)).Normalize();
        if (timestamp.IsZero)
            return null;

        if (OperatingSystem.IsWindows())
        {
            // Preserve the Windows omit marker and its signed rounding at 100 ns.
            var beforeEpoch = timestamp.UnixSeconds < 0;
            if (beforeEpoch && timestamp.Nanoseconds == 999_999_999)
                return null;
            var nanos = (timestamp.Nanoseconds + (beforeEpoch ? 99 : 0)) / 100 * 100;
            return timestamp with { Nanoseconds = nanos };
        }

        return timestamp;
    }

    private static void SetUnixTimes(string path, FiletimeTimestamp? access, FiletimeTimestamp? write)
    {
        var linux = OperatingSystem.IsLinux();
        var atCurrentDirectory = linux ? -100 : -2;
        var noFollow = linux ? 0x100 : 0x20;
        var omit = linux ? 0x3ffffffe : -2;
        var times = new FileTimes(
            access is { } atime ? new Timespec(atime.UnixSeconds, atime.Nanoseconds) : new Timespec(0, omit),
            write is { } mtime ? new Timespec(mtime.UnixSeconds, mtime.Nanoseconds) : new Timespec(0, omit));
        if (Utimensat(atCurrentDirectory, path, in times, noFollow) == 0)
            return;

        var error = Marshal.GetLastPInvokeError();
        if (error == 2)
            throw new FileNotFoundException(null, path);
        var inner = new Win32Exception(error);
        if (error is 1 or 13)
            throw new UnauthorizedAccessException(inner.Message, inner);
        throw new IOException(inner.Message, inner);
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

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct Timespec
    {
        public long Seconds { get; init; }
        public long Nanoseconds { get; init; }

        public Timespec(long Seconds, long Nanoseconds)
        {
            this.Seconds = Seconds;
            this.Nanoseconds = Nanoseconds;
        }

        public void Deconstruct(out long Seconds, out long Nanoseconds)
        {
            Seconds = this.Seconds;
            Nanoseconds = this.Nanoseconds;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct FileTimes
    {
        public Timespec Access { get; init; }
        public Timespec Modified { get; init; }

        public FileTimes(Timespec Access, Timespec Modified)
        {
            this.Access = Access;
            this.Modified = Modified;
        }

        public void Deconstruct(out Timespec Access, out Timespec Modified)
        {
            Access = this.Access;
            Modified = this.Modified;
        }
    }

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
}
