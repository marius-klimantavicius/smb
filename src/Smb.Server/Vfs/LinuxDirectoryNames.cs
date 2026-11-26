using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Unicode;
using Microsoft.Win32.SafeHandles;

namespace Smb.Server.Vfs;

internal static class LinuxDirectoryNames
{
    internal static IEnumerable<byte[]> Read(SafeFileHandle directory)
    {
        // fdopendir takes ownership on success. Open "." with its own directory offset.
        const int closeOnExec = 0x80000;
        int fd = OpenAt(directory, ".", closeOnExec);
        if (fd < 0)
            throw DirectoryError();
        using var scan = new SafeFileHandle(fd, ownsHandle: true);
        nint stream = OpenDir(scan);
        if (stream == 0)
            throw DirectoryError();
        scan.SetHandleAsInvalid();
        try
        {
            while (true)
            {
                // Linux dirent64 has two 64-bit fields, a record length, a type byte, then d_name.
                nint record = Environment.Is64BitProcess ? ReadDir(stream) : ReadDir64(stream);
                if (record == 0)
                {
                    if (Marshal.GetLastPInvokeError() != 0)
                        throw DirectoryError();
                    yield break;
                }
                const int nameOffset = 19;
                int capacity = (ushort)Marshal.ReadInt16(record, 16) - nameOffset;
                byte[] bytes = new byte[capacity];
                Marshal.Copy(record + nameOffset, bytes, 0, capacity);
                int length = Array.IndexOf(bytes, (byte)0);
                if (length < 0)
                    throw new IOException("The directory entry has no terminating name byte.");
                if (length == 0)
                    continue;
                Array.Resize(ref bytes, length + 1);
                yield return bytes;
            }
        }
        finally { CloseDir(stream); }
    }

    internal static string? ReadLink(SafeFileHandle directory, byte[] name)
    {
        for (int capacity = 256; ; capacity = checked(capacity * 2))
        {
            byte[] target = new byte[capacity];
            nint length = ReadLinkAt(directory, name, target, (nuint)target.Length);
            if (length < 0)
                return null;
            if (length < capacity)
            {
                var bytes = target.AsSpan(0, (int)length);
                return Utf8.IsValid(bytes) ? Encoding.UTF8.GetString(bytes) : null;
            }
        }
    }

    private static IOException DirectoryError()
    {
        var error = new Win32Exception(Marshal.GetLastPInvokeError());
        return new IOException(error.Message, error);
    }

    [DllImport("libc", EntryPoint = "openat", SetLastError = true)]
    private static extern int OpenAt(SafeFileHandle directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "fdopendir", SetLastError = true)]
    private static extern nint OpenDir(SafeFileHandle descriptor);

    [DllImport("libc", EntryPoint = "readdir", SetLastError = true)]
    private static extern nint ReadDir(nint directoryStream);

    [DllImport("libc", EntryPoint = "readdir64", SetLastError = true)]
    private static extern nint ReadDir64(nint directoryStream);

    [DllImport("libc", EntryPoint = "closedir")]
    private static extern int CloseDir(nint directoryStream);

    [DllImport("libc", EntryPoint = "readlinkat")]
    private static extern nint ReadLinkAt(SafeFileHandle directory, byte[] name, [Out] byte[] target, nuint length);
}
