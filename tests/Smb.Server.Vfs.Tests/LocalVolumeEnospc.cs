using Smb.Server.Vfs;

internal static class LocalVolumeEnospc
{
    public static void Run(string root)
    {
        const int block = 4096;
        const int noSpace = 28;
        const string data = "data";
        var backend = new LocalBackend(root);
        var handle = backend.Open(new OpenOptions(data, CreateDisposition.Open));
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
            var result = handle.WriteWithResult(offset, payload);
            if (result.BytesWritten != 0 || result.Error is not IOException { HResult: noSpace } error)
                throw new InvalidOperationException($"{phase} returned {result} instead of zero with ENOSPC.");
            Console.WriteLine($"{phase}: {error.GetType().FullName}, HResult={error.HResult}, count={result.BytesWritten}");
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
            const int end = 2 * block;
            try
            {
                backend.CopyChunk(data, end - 1, end, 2);
                throw new InvalidOperationException("Copying the last source byte onto a full volume succeeded.");
            }
            catch (IOException error) when (error.HResult == noSpace)
            {
                CheckStored(end);
            }
            try
            {
                backend.CopyChunk(data, end, end, 2);
                throw new InvalidOperationException("Copying from EOF succeeded.");
            }
            catch (EndOfStreamException)
            {
                CheckStored(end);
            }
            Console.WriteLine("full-volume copy: one source byte returned ENOSPC; zero source bytes returned EOF");
            backend.Remove("filler");
            var retry = handle.WriteWithResult(2 * block, expected.AsSpan(2 * block));
            if (retry != new HandleWriteResult(block, null))
                throw new IOException($"Unexpected retry WRITE result: {retry}");
            CheckStored(3 * block);
            Console.WriteLine($"retry: count={retry.BytesWritten}, stored={3 * block}, exact bytes verified");
        }
        finally
        {
            handle.Close();
        }
    }
}
