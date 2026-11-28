using Smb.Server.Vfs;

internal static class LinuxDirectoryIo
{
    public static void Run()
    {
        if (!OperatingSystem.IsLinux())
            return;

        using var root = new ScratchDirectory();
        var path = Path.Combine(root.Path, "parent", "directory");
        Directory.CreateDirectory(path);
        var backend = new LocalBackend(root.Path);
        var handle = backend.Open(new OpenOptions("parent/./directory", CreateDisposition.Open));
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
            foreach (var offset in new long[] { -1, 0, long.MaxValue })
            foreach (var buffer in new byte[][] { [], [0xa5, 0xa5] })
            {
                var (bytesRead, readError) = handle.ReadWithError(offset, buffer);
                var write = handle.WriteWithResult(offset, buffer);

                var request = $"closed={closed}, offset={offset}, size={buffer.Length}";
                if (bytesRead != 0 || write.BytesWritten != 0 || buffer.Any(value => value != 0xa5))
                    throw new InvalidOperationException($"Unexpected I/O progress for {request}.");
                CheckError("read", readError, offset == long.MaxValue ? 22 : 21); // EINVAL or EISDIR
                CheckError("write", write.Error, 9); // EBADF

                void CheckError(string operation, Exception? error, int errno)
                {
                    var matches = (offset, buffer.Length, closed) switch
                    {
                        (< 0, _, _) => error is ArgumentOutOfRangeException { ParamName: "offset" } &&
                            error.Message.StartsWith($"{operation}at {path}: negative offset", StringComparison.Ordinal),
                        (_, 0, _) => error is null,
                        (_, _, true) => error is LocalHandleClosedException { NativeErrorCode: null } disposed &&
                            disposed.Operation == operation && disposed.Path == path,
                        _ => error is IOException && error.HResult == errno &&
                            error.Message.StartsWith($"{operation} {path}: ", StringComparison.Ordinal),
                    };
                    if (!matches)
                        throw new InvalidOperationException(
                            $"Unexpected {operation} for {request}. Read error: {readError?.Message}; write result: {write}.", error);
                }
            }
        }
    }
}
