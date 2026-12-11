using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Smb.Server.Vfs;

public sealed partial class LocalBackend
{
    private static FileStream OpenWindowsRenameFile(string path, FileStreamOptions options, uint desiredAccess)
    {
        const uint readAttributes = 0x80;

        var access = desiredAccess | readAttributes;

        // FileMode values CreateNew through Truncate match Win32 creation dispositions.
        var handle = CreateFile(ExtendedWindowsPath(path), access, options.Share, IntPtr.Zero, (uint)options.Mode, 0, IntPtr.Zero);
        try
        {
            if (handle.IsInvalid)
                throw NativeFileError();

            return new FileStream(handle, options.Access, bufferSize: 1);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static unsafe void RenameWindowsHandle(SafeFileHandle handle, string destination, bool replace)
    {
        // FILE_RENAME_INFO aligns RootDirectory to a pointer and follows it with a DWORD and UTF-16 name.
        var name = MemoryMarshal.AsBytes(ExtendedWindowsPath(destination).AsSpan());
        var lengthOffset = 2 * IntPtr.Size;
        var nameOffset = lengthOffset + sizeof(uint);
        var buffer = new byte[Math.Max(3 * IntPtr.Size, checked(nameOffset + name.Length + sizeof(char)))];
        buffer[0] = replace ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(lengthOffset), name.Length);
        name.CopyTo(buffer.AsSpan(nameOffset));
        fixed (byte* info = buffer)
        {
            const int fileRenameInfo = 3;
            if (SetFileInformationByHandle(handle, fileRenameInfo, info, (uint)buffer.Length) == 0)
                throw NativeFileError();
        }
    }

    private static unsafe void SetLocalAllocation(SafeFileHandle handle, long size)
    {
        if (OperatingSystem.IsWindows())
        {
            const int fileAllocationInfo = 5;
            if (SetFileInformationByHandle(handle, fileAllocationInfo, &size, sizeof(long)) == 0)
                throw NativeFileError();

            // NTFS rounds the allocation to clusters. EOF must still fit the exact SMB byte count.
            if (RandomAccess.GetLength(handle) > size)
                RandomAccess.SetLength(handle, size);

            return;
        }

        var eof = RandomAccess.GetLength(handle);
        if (size <= eof)
        {
            RandomAccess.SetLength(handle, size);
            return;
        }

        if (!OperatingSystem.IsLinux())
            throw new NotSupportedException("The local filesystem does not support allocation reservations on this platform.");

        const int keepSize = 1;
        try
        {
            if (Fallocate(handle, keepSize, 0, size) != 0)
            {
                var cause = new Win32Exception(Marshal.GetLastPInvokeError());
                if (cause.NativeErrorCode is 38 or 95) // ENOSYS or EOPNOTSUPP
                    throw new NotSupportedException(cause.Message, cause);

                throw new IOException(cause.Message, cause);
            }
        }
        catch (EntryPointNotFoundException error)
        {
            throw new NotSupportedException("The C library does not support allocation reservations.", error);
        }
    }

    private static IOException NativeFileError()
    {
        var cause = new Win32Exception(Marshal.GetLastPInvokeError());
        return new IOException(cause.Message, cause);
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int SetFileInformationByHandle(SafeFileHandle handle, int informationClass, void* info, uint size);

    [LibraryImport("libc", EntryPoint = "fallocate64", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int Fallocate(SafeFileHandle handle, int mode, long offset, long length);
}
