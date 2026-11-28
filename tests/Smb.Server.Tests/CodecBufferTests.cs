using System.Buffers;
using Smb.Server;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;
using FileInfo = Smb.Server.Vfs.FileInfo;

internal static class CodecBufferTests
{
    internal static void Run()
    {
        var vectors = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "codec-buffers.tsv"))
            .Select(line => line.Split('\t'))
            .ToDictionary(fields => fields[0], fields => fields[1..]);

        var stamp = DateTimeOffset.UnixEpoch.AddTicks(TimeSpan.TicksPerSecond + 2);
        FileInfo[] entries =
        [
            new FileInfo("水書a", 123, false, 0, stamp, stamp, stamp, stamp),
            new FileInfo("é", 0, true, 0, stamp, stamp, stamp, stamp),
        ];
        VerifyDirectory("directory-grow", false, 3, 8 + 64 + 7);
        VerifyDirectory("directory-id-both-grow", true, 3, 8 + 104 + 7);
        VerifyDirectory("directory-compound", true, 136, 8 + 112 + 112 + 2);

        void VerifyDirectory(string name, bool idBoth, int prefixLength, int room)
        {
            var writer = CreateBuffer(prefixLength, room, out _);
            using var scan = new ServerConnection.DirectoryScan("*", entries);
            var infoClass = (byte)(idBoth ? FileIdBothDirectoryInformation : FileDirectoryInformation);
            var status = ServerConnection.AppendDirectoryPage(writer, scan, infoClass, 4096);
            if (status != StatusSuccess)
                throw new InvalidOperationException($"{name} returned status {status:X8}.");
            var expected = Convert.FromHexString(vectors[$"codec-{name}"][0]);
            WriteUInt16LittleEndian(expected.AsSpan(prefixLength + 2), HeaderSize + 8);
            if (!writer.WrittenSpan.SequenceEqual(expected))
                throw new InvalidOperationException($"{name} produced unexpected directory records.");
        }

    }

    private static ArrayBufferWriter<byte> CreateBuffer(int prefixLength, int room, out Memory<byte> backing)
    {
        var writer = new ArrayBufferWriter<byte>(prefixLength + room);
        backing = writer.GetMemory(writer.Capacity);
        backing.Span.Fill(0xA5);
        for (var i = 0; i < prefixLength; i++)
            backing.Span[i] = (byte)(0x80 + i % 64);
        writer.Advance(prefixLength);
        return writer;
    }
}
