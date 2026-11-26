using Smb.Server.Vfs;

internal static class LocalVolumeEnospc
{
    public static void Run(string root)
    {
        const int block = 4096;
        const int noSpace = 28;
        const string data = "data";
        var backend = new LocalBackend(root);
        IHandle handle = backend.Open(new(data, CreateDisposition.Open));
        var expected = new byte[3 * block];
        expected.AsSpan(0, block).Fill(0x53);
        expected.AsSpan(block, block).Fill(0x61);
        expected.AsSpan(2 * block).Fill(0x62);

        void CheckStored(int length)
        {
            if (handle.Stat().Size != length ||
                !File.ReadAllBytes(Path.Combine(root, data)).AsSpan().SequenceEqual(expected.AsSpan(0, length)))
                throw new InvalidDataException($"Expected {length} exact bytes after WRITE.");
        }

        void CheckFull(string phase, int offset, ReadOnlySpan<byte> payload)
        {
            try
            {
                int count = handle.Write(offset, payload);
                throw new InvalidOperationException($"{phase} returned {count} instead of ENOSPC.");
            }
            catch (IOException error) when (error.HResult == noSpace)
            {
                string count = error is HandleIoException result ? $"{result.BytesTransferred}" : "unavailable";
                Console.WriteLine($"{phase}: {error.GetType().FullName}, HResult={error.HResult}, count={count}");
            }
            CheckStored(2 * block);
            Console.WriteLine($"{phase}: stored={2 * block}, exact bytes verified");
        }

        try
        {
            if (handle.Write(0, expected.AsSpan(0, block)) != block)
                throw new IOException("The seed WRITE returned a short count.");
            CheckStored(block);
            CheckFull("partial", block, expected.AsSpan(block));
            CheckFull("zero progress", 2 * block, expected.AsSpan(2 * block));
            backend.Remove("filler");
            int count = handle.Write(2 * block, expected.AsSpan(2 * block));
            if (count != block)
                throw new IOException("The retry WRITE returned a short count.");
            CheckStored(3 * block);
            Console.WriteLine($"retry: count={count}, stored={3 * block}, exact bytes verified");
        }
        finally
        {
            handle.Close();
        }
    }
}
