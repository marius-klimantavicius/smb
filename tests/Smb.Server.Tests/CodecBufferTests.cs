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
            new("水書a", 123, false, 0, stamp, stamp, stamp, stamp),
            new("é", 0, true, 0, stamp, stamp, stamp, stamp)
        ];
        VerifyDirectory("directory-grow", false, 3, 8 + 64 + 7);
        VerifyDirectory("directory-id-both-grow", true, 3, 8 + 104 + 7);
        VerifyDirectory("directory-compound", true, 136, 8 + 112 + 112 + 2);

        VerifyNotify("notify-exact-storage", 16, 45);
        VerifyNotify("notify-short-budget", 40, 29);
        VerifyNotify("notify-chained", 38, 48);

        void VerifyDirectory(string name, bool idBoth, int prefixLength, int room)
        {
            var writer = CreateBuffer(prefixLength, room, out _);
            using var scan = new ServerConnection.DirectoryScan("*", entries);
            uint status = ServerConnection.AppendDirectoryPage(writer, scan, idBoth, 4096);
            if (status != StatusSuccess)
                throw new InvalidOperationException($"{name} returned status {status:X8}.");
            byte[] expected = Convert.FromHexString(vectors[$"codec-{name}"][0]);
            WriteUInt16LittleEndian(expected.AsSpan(prefixLength + 2), HeaderSize + 8);
            if (!writer.WrittenSpan.SequenceEqual(expected))
                throw new InvalidOperationException($"{name} produced unexpected directory records.");
        }

        void VerifyNotify(string name, int room, int limit)
        {
            var writer = CreateBuffer(HeaderSize, 14 + room, out var backing);
            if (!ServerConnection.TryAppendNotificationEvent(writer, 1, "x", limit))
                throw new InvalidOperationException($"{name} did not append its first record.");
            if (ServerConnection.TryAppendNotificationEvent(writer, 3, "水書", limit))
                ServerConnection.TryAppendNotificationEvent(writer, 2, "abc", limit);
            Match(name, writer, backing);
        }

        void Match(string name, ArrayBufferWriter<byte> writer, Memory<byte> backing, int? outputOffsetField = null)
        {
            string[] expected = vectors[$"codec-{name}"];
            byte[] expectedBytes = Convert.FromHexString(expected[0]);
            if (outputOffsetField is int offset)
                WriteUInt16LittleEndian(expectedBytes.AsSpan(offset), HeaderSize + 8);
            if (!writer.WrittenSpan.SequenceEqual(expectedBytes))
                throw new InvalidOperationException($"{name} produced unexpected bytes.");
            byte[] expectedBacking = Convert.FromHexString(expected[1]);
            if (outputOffsetField is int backingOffset && writer.WrittenSpan.Overlaps(backing.Span))
                WriteUInt16LittleEndian(expectedBacking.AsSpan(backingOffset), HeaderSize + 8);
            if (!backing.Span.SequenceEqual(expectedBacking))
                throw new InvalidOperationException($"{name} left unexpected bytes in the original buffer.");
        }
    }

    private static ArrayBufferWriter<byte> CreateBuffer(int prefixLength, int room, out Memory<byte> backing)
    {
        var writer = new ArrayBufferWriter<byte>(prefixLength + room);
        backing = writer.GetMemory(writer.Capacity);
        backing.Span.Fill(0xA5);
        for (int i = 0; i < prefixLength; i++)
            backing.Span[i] = (byte)(0x80 + i % 64);
        writer.Advance(prefixLength);
        return writer;
    }
}
