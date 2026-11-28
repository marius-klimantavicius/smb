using Smb.Server.Vfs;

internal static class WindowsDirectoryIo
{
    public static void Run()
    {
        if (!OperatingSystem.IsWindows())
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
            foreach (var offset in new long[] { -1, 0, 1, long.MaxValue })
            foreach (var buffer in new byte[][] { [], [0xa5, 0xa5] })
            {
                var (bytesRead, readError) = handle.ReadWithError(offset, buffer);
                CheckResult("read", bytesRead, readError);
                var write = handle.WriteWithResult(offset, buffer);
                CheckResult("write", write.BytesWritten, write.Error);

                void CheckResult(string operation, int count, Exception? error)
                {
                    var matches = (offset, buffer.Length, closed) switch
                    {
                        (< 0, _, _) => error is ArgumentOutOfRangeException { ParamName: "offset" } &&
                            error.Message.StartsWith($"{operation}at {path}: negative offset", StringComparison.Ordinal),
                        (_, 0, _) => error is null,
                        (_, _, true) => error is LocalHandleClosedException { NativeErrorCode: null } disposed &&
                            disposed.Operation == operation && disposed.Path == path,
                        _ => (operation == "read"
                            ? error is IOException { HResult: unchecked((int)0x80070001) } // ERROR_INVALID_FUNCTION
                            : error is UnauthorizedAccessException { HResult: unchecked((int)0x80070005) }) && // ERROR_ACCESS_DENIED
                            error.Message.StartsWith($"{operation} {path}: ", StringComparison.Ordinal),
                    };
                    if (!matches || count != 0 || buffer.Any(value => value != 0xa5))
                        throw new InvalidOperationException(
                            $"Unexpected {operation} result with closed={closed}, offset={offset}, size={buffer.Length}, count={count}.", error);
                }
            }
        }
    }
}
