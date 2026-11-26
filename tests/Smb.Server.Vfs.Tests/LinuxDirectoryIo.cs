using Smb.Server.Vfs;

internal static class LinuxDirectoryIo
{
    public static void Run()
    {
        if (!OperatingSystem.IsLinux())
            return;

        using var root = new ScratchDirectory();
        string path = Path.Combine(root.Path, "parent", "directory");
        Directory.CreateDirectory(path);
        var backend = new LocalBackend(root.Path);
        IHandle handle = backend.Open(new("parent/./directory", CreateDisposition.Open));
        try
        {
            CheckIo(closed: false);
        }
        finally
        {
            handle.Close();
        }
        CheckIo(closed: true);

        void CheckIo(bool closed)
        {
            foreach (long offset in new long[] { -1, 0, long.MaxValue })
            foreach (byte[] buffer in new byte[][] { [], [0xa5, 0xa5] })
            {
                int bytesRead = 0;
                Exception? readError = null;
                try
                {
                    bytesRead = handle.Read(offset, buffer);
                }
                catch (Exception error)
                {
                    readError = error;
                }
                var write = handle.WriteWithResult(offset, buffer);

                string request = $"closed={closed}, offset={offset}, size={buffer.Length}";
                if (bytesRead != 0 || write.BytesWritten != 0 || buffer.Any(value => value != 0xa5))
                    throw new InvalidOperationException($"Unexpected I/O progress for {request}.");
                CheckError("read", readError, offset == long.MaxValue ? 22 : 21); // EINVAL or EISDIR
                CheckError("write", write.Error, 9); // EBADF

                void CheckError(string operation, Exception? error, int errno)
                {
                    bool matches = (offset, buffer.Length, closed) switch
                    {
                        (< 0, _, _) => error is ArgumentOutOfRangeException { ParamName: "offset" } &&
                            error.Message.StartsWith($"{operation}at {path}: negative offset", StringComparison.Ordinal),
                        (_, 0, _) => error is null,
                        (_, _, true) => error is LocalHandleClosedException { NativeErrorCode: null } disposed &&
                            disposed.Operation == operation && disposed.Path == path,
                        _ => error is IOException && error.HResult == errno &&
                            error.Message.StartsWith($"{operation} {path}: ", StringComparison.Ordinal)
                    };
                    if (!matches)
                        throw new InvalidOperationException(
                            $"Unexpected {operation} for {request}. Read error: {readError?.Message}; write result: {write}.", error);
                }
            }
        }
    }
}
