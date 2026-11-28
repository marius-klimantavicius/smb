using System.ComponentModel;
using System.Runtime.InteropServices;
using Smb.Server.Vfs;

internal static class CopyChunkFileSizeLimit
{
    private const int FileSizeResource = 1; // RLIMIT_FSIZE
    private const int FileSizeSignal = 25; // SIGXFSZ
    private const int FileTooLarge = 27; // EFBIG
    private static readonly nint IgnoreSignal = 1; // SIG_IGN

    public static void Run()
    {
        if (!OperatingSystem.IsLinux() || !Environment.Is64BitProcess)
            return;

        using var share = new ScratchDirectory();
        const string name = "limited";
        const int limit = 1024;
        const int prefixLength = 3;
        const int writeOffset = limit - prefixLength;
        byte[] initial = [1, 2, 3, 4, 5];

        var path = Path.Combine(share.Path, name);
        File.WriteAllBytes(path, initial);
        const string copyName = "copy-name";

        var copyPath = Path.Combine(share.Path, copyName);
        File.CreateSymbolicLink(copyPath, name);

        var backend = new LocalBackend(share.Path);

        CheckLimitCall(GetResourceLimit(FileSizeResource, out var original));

        var reduced = original;
        reduced.Current = limit;

        var previousSignalHandler = SetSignalHandler(FileSizeSignal, IgnoreSignal);
        if (previousSignalHandler == -1)
            throw new Win32Exception(Marshal.GetLastPInvokeError());

        try
        {
            CheckLimitCall(SetResourceLimit(FileSizeResource, in reduced));

            // The source fills only five of the eight requested bytes. The write accepts three
            // before failing, and that failure takes precedence over source EOF.
            try
            {
                backend.CopyChunk(copyName, 0, writeOffset, 8);
                throw new InvalidOperationException("Expected the destination write to exceed the limit.");
            }
            catch (IOException error)
            {
                CheckFileTooLarge(error, "write", copyPath);
            }

            var actual = File.ReadAllBytes(path);
            var expected = new byte[limit];
            initial.CopyTo(expected, 0);
            initial.AsSpan(0, prefixLength).CopyTo(expected.AsSpan(writeOffset));
            if (!actual.AsSpan().SequenceEqual(expected))
                throw new InvalidDataException("The short destination write left unexpected bytes.");

            var handle = backend.Open(new OpenOptions(name, CreateDisposition.Open));
            try
            {
                var setter = (ISetInfoer)handle;
                try
                {
                    setter.SetInfo(new SetInfoRequest { EndOfFile = limit + 1 });
                    throw new InvalidOperationException("Expected the extension to exceed the file-size limit.");
                }
                catch (IOException error)
                {
                    CheckFileTooLarge(error, "truncate", path);
                }

                try
                {
                    setter.SetInfo(new SetInfoRequest { EndOfFile = -1 });
                    throw new InvalidOperationException("Expected a negative length to fail.");
                }
                catch (ArgumentOutOfRangeException)
                {
                }

                if (handle.Stat().Size != limit || !File.ReadAllBytes(path).AsSpan().SequenceEqual(expected))
                    throw new InvalidDataException("Failed length changes modified the file.");

                setter.SetInfo(new SetInfoRequest { EndOfFile = initial.Length });
                if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(initial))
                    throw new InvalidDataException("Truncating the same handle did not preserve its prefix.");

                // The pinned Go backend reports zero with EFBIG after storing the three-byte prefix.
                var write = handle.WriteWithResult(writeOffset, initial);
                if (write.BytesWritten != 0)
                    throw new InvalidOperationException($"Expected zero bytes from the failed direct write, got {write.BytesWritten}.");

                CheckFileTooLarge(write.Error, "write", path);
                if (handle.Stat().Size != limit || !File.ReadAllBytes(path).AsSpan().SequenceEqual(expected))
                    throw new InvalidDataException("The direct write left unexpected bytes.");

                var retryOffset = limit - initial.Length;
                var retry = handle.WriteWithResult(retryOffset, initial);
                if (retry.BytesWritten != initial.Length || retry.Error is not null)
                    throw new InvalidOperationException($"Expected the retry to write all bytes, got {retry}.");

                initial.CopyTo(expected, retryOffset);
                if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(expected))
                    throw new InvalidDataException("The successful retry left unexpected bytes.");
            }
            finally
            {
                handle.Close();
            }
        }
        finally
        {
            var result = SetResourceLimit(FileSizeResource, in original);
            var limitError = Marshal.GetLastPInvokeError();
            if (SetSignalHandler(FileSizeSignal, previousSignalHandler) == -1)
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            if (result != 0)
                throw new Win32Exception(limitError);
        }
    }

    private static void CheckFileTooLarge(Exception? error, string operation, string path)
    {
        if (error is not IOException { HResult: FileTooLarge } || error.Message != $"{operation} {path}: file too large")
            throw new InvalidOperationException($"Expected {operation} on {path} to report EFBIG with the opening path.", error);
    }

    private static void CheckLimitCall(int result)
    {
        if (result != 0)
            throw new Win32Exception(Marshal.GetLastPInvokeError());
    }

    [DllImport("libc", EntryPoint = "getrlimit", SetLastError = true)]
    private static extern int GetResourceLimit(int resource, out ResourceLimit limit);

    [DllImport("libc", EntryPoint = "setrlimit", SetLastError = true)]
    private static extern int SetResourceLimit(int resource, in ResourceLimit limit);

    [DllImport("libc", EntryPoint = "signal", SetLastError = true)]
    private static extern nint SetSignalHandler(int signal, nint handler);

    [StructLayout(LayoutKind.Sequential)]
    private struct ResourceLimit
    {
        public ulong Current;
        public ulong Maximum;
    }
}
