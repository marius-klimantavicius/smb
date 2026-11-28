using System.Runtime.InteropServices;
using System.Text;
using Smb.Server.Vfs;

internal static class LinuxDirectoryNames
{
    public static void Run()
    {
        if (!OperatingSystem.IsLinux())
            return;

        using var root = new ScratchDirectory();

        // The first and third names have the same display string but different bytes and sizes.
        byte[][] names = [[0xe2, 0x82, 0x41], "水🌲"u8.ToArray(), "��A"u8.ToArray(), [0xff]];

        var paths = new List<byte[]>();
        var modified = new DateTime(2024, 1, 2, 3, 4, 5, DateTimeKind.Utc);

        try
        {
            for (var i = 0; i < names.Length; i++)
            {
                var source = Path.Combine(root.Path, "seed");
                File.WriteAllBytes(source, new byte[i + 1]);
                File.SetLastWriteTimeUtc(source, modified);
                byte[] path = [.. Encoding.UTF8.GetBytes(root.Path + "/"), .. names[i], 0];
                if (Rename(source, path) != 0)
                    throw new IOException($"Could not create byte-valued filename, errno {Marshal.GetLastPInvokeError()}.");

                paths.Add(path);
            }

            var directory = new LocalBackend(root.Path).Open(new OpenOptions("", CreateDisposition.Open));
            try
            {
                Check("*", [0, 1, 2, 3]);
                Check("??A", [0, 2]);
                Check("��A", [2]);
                Check("?", [3]);
                CheckBytes([0xe2, 0x82, 0x41], [0]);
                CheckBytes([(byte)'*', 0x82, 0x41], [0]);
                CheckBytes([0xff], [3]);
                CheckBytes("[�]"u8.ToArray(), [3]);
                CheckBytes([], [0, 1, 2, 3]);
                CheckBadPattern([(byte)'[', 0xff, (byte)']'], """vfs: bad search pattern "[\xff]": syntax error in pattern""");
                CheckBadPattern([0xff, (byte)'['], """vfs: bad search pattern "\xff[": syntax error in pattern""");

                // The listing must also work when only the malformed bytes produce replacement characters.
                File.Delete(Path.Combine(root.Path, "��A"));
                Check("*", [0, 1, 3]);

                var linkPath = Path.Combine(root.Path, "alias");
                File.CreateSymbolicLink(linkPath, "水🌲");

                var linkTime = new Smb.Wire.FiletimeTimestamp(1704164645, 123456789);
                if (Environment.Is64BitProcess)
                    LocalFileTimes.Set(linkPath, null, false, new SetInfoRequest { LastWriteTimestamp = linkTime });

                byte[] linkName = [.. Encoding.UTF8.GetBytes(root.Path + "/"), 0xff, (byte)'L', 0];
                if (Rename(linkPath, linkName) != 0)
                    throw new IOException($"Could not create byte-valued alias, errno {Marshal.GetLastPInvokeError()}.");

                paths.Add(linkName);

                var link = directory.Enumerate("?L").Single();
                if (!link.GetUtf8NameBytes().AsSpan().SequenceEqual([(byte)0xff, (byte)'L']) || link.IsDir || link.Size != "水🌲"u8.Length || (Environment.Is64BitProcess && link.LastWriteTimestamp != linkTime))
                    throw new InvalidOperationException("Byte-valued alias did not report its link entry.");
            }
            finally
            {
                directory.Close();
            }

            void CheckBadPattern(byte[] pattern, string message)
            {
                try
                {
                    _ = directory.EnumerateBytes(pattern).ToArray();
                }
                catch (ArgumentException error) when (error.ParamName == "pattern" && error.Message == message)
                {
                    return;
                }

                throw new InvalidOperationException($"Expected the search pattern error {message}.");
            }

            void CheckBytes(byte[] pattern, int[] indices)
            {
                var listing = directory.EnumerateBytes(pattern);
                var display = Convert.ToHexString(pattern);
                pattern.AsSpan().Fill((byte)'z');
                CheckEntries(display, listing, indices);
            }

            void Check(string pattern, int[] indices) => CheckEntries(pattern, directory.Enumerate(pattern), indices);

            void CheckEntries(string pattern, IEnumerable<Smb.Server.Vfs.FileInfo> listing, int[] indices)
            {
                var entries = listing.ToArray();
                if (entries.Length != indices.Length)
                    throw new InvalidOperationException($"Pattern {pattern} returned {entries.Length} entries instead of {indices.Length}.");

                for (var i = 0; i < entries.Length; i++)
                {
                    var index = indices[i];
                    var entry = entries[i];
                    if (!entry.GetUtf8NameBytes().SequenceEqual(names[index]) || entry.Size != index + 1 || entry.IsDir || entry.LastWrite.UtcDateTime != modified)
                        throw new InvalidOperationException($"Pattern {pattern} returned incorrect name or metadata at {i}: {Convert.ToHexString(entry.GetUtf8NameBytes())}.");
                }
            }
        }
        finally
        {
            foreach (var path in paths)
                Unlink(path);
        }
    }

    [DllImport("libc", EntryPoint = "rename", SetLastError = true)]
    private static extern int Rename([MarshalAs(UnmanagedType.LPUTF8Str)] string source, byte[] destination);

    [DllImport("libc", EntryPoint = "unlink")]
    private static extern int Unlink(byte[] path);
}
