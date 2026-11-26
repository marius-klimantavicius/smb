using System.Buffers;
using Smb.Server;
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
            new("水📄a", 123, false, 0, stamp, stamp, stamp, stamp),
            new("é", 0, true, 0, stamp, stamp, stamp, stamp)
        ];
        VerifyDirectory("directory-grow", false, 3, 8 + 64 + 7);
        VerifyDirectory("directory-id-both-grow", true, 3, 8 + 104 + 7);
        VerifyDirectory("directory-compound", true, 136, 8 + 112 + 112 + 2);
        VerifyDirectory("directory-empty-budget", false, 3, 7, 79, StatusNoMoreFiles);

        VerifyNotify("notify-exact-storage", 16, 45);
        VerifyNotify("notify-short-budget", 40, 29);
        VerifyNotify("notify-chained", 38, 48);

        void VerifyDirectory(string name, bool idBoth, int prefixLength, int room,
            uint limit = 4096, uint expectedStatus = StatusSuccess)
        {
            var writer = CreateBuffer(prefixLength, room, out var backing);
            uint status = ServerConnection.AppendDirectoryPage(writer, entries, idBoth, limit);
            if (status != expectedStatus)
                throw new InvalidOperationException($"{name} returned status {status:X8}.");
            Match(name, writer, backing);
        }

        void VerifyNotify(string name, int room, int limit)
        {
            var writer = CreateBuffer(HeaderSize, 14 + room, out var backing);
            if (!ServerConnection.TryAppendNotificationEvent(writer, 1, "x", limit))
                throw new InvalidOperationException($"{name} did not append its first record.");
            if (ServerConnection.TryAppendNotificationEvent(writer, 3, "水📄", limit))
                ServerConnection.TryAppendNotificationEvent(writer, 2, "abc", limit);
            Match(name, writer, backing);
        }

        void Match(string name, ArrayBufferWriter<byte> writer, Memory<byte> backing)
        {
            string[] expected = vectors[$"codec-{name}"];
            if (!writer.WrittenSpan.SequenceEqual(Convert.FromHexString(expected[0])))
                throw new InvalidOperationException($"{name} produced different bytes than Go.");
            if (!backing.Span.SequenceEqual(Convert.FromHexString(expected[1])))
                throw new InvalidOperationException($"{name} left different bytes in the original buffer than Go.");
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
