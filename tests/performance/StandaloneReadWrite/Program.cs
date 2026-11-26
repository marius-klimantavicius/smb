using System.Diagnostics;
using Smb.Authentication;
using Smb.Client;

const int KiB = 1024;
const int MiB = 1024 * KiB;
const string path = "sequential.bin";

if (args.Length != 1 || !int.TryParse(args[0], out int port))
    throw new ArgumentException("Pass the managed fixture's loopback port.");

byte[] expected = new byte[128 * MiB];
new Random(12345).NextBytes(expected);
byte[] actual = new byte[expected.Length];

using var initiator = new NtlmInitiator(user: "alice", password: "secret", domain: "WORKGROUP");
var dialer = new Dialer { Initiator = initiator };
await using var session = await dialer.ConnectAsync("127.0.0.1", port);
await using var share = await session.MountAsync("share");
if (session.Dialect != SmbDialect.Smb302 || !session.RequiresSigning || session.IsGuest || share.IsEncrypted)
    throw new InvalidOperationException("Expected an authenticated, signing-required, unencrypted SMB 3.0.2 share.");

await MeasureAsync(4 * KiB, warmupBytes: 8 * MiB, sampleBytes: 64 * MiB);
await MeasureAsync(MiB, warmupBytes: 32 * MiB, sampleBytes: 128 * MiB);

await share.UnmountAsync();
await session.LogoffAsync();

async Task MeasureAsync(int size, int warmupBytes, int sampleBytes)
{
    await TransferAsync(size, warmupBytes);
    var (write, read) = await TransferAsync(size, sampleBytes);
    Print("write", write);
    Print("read", read);

    void Print(string operation, TimeSpan elapsed) => Console.WriteLine(FormattableString.Invariant(
        $"{operation} {size} {sampleBytes / size} {sampleBytes} {elapsed.TotalSeconds:F6} {sampleBytes / (double)MiB / elapsed.TotalSeconds:F3}"));
}

async Task<(TimeSpan Write, TimeSpan Read)> TransferAsync(int size, int length)
{
    TimeSpan writeTime;
    await using (var writer = await share.CreateAsync(path))
    {
        long start = Stopwatch.GetTimestamp();
        for (int offset = 0; offset < length; offset += size)
            writer.Write(expected, offset, size);
        writeTime = Stopwatch.GetElapsedTime(start);
        if (writer.Position != length)
            throw new IOException($"Unexpected position after writing {length} bytes.");
    }

    // Poison the destination so a missed buffer update cannot reuse the warmup's bytes.
    for (int offset = 0; offset < length; offset++)
        actual[offset] = (byte)~expected[offset];

    TimeSpan readTime;
    await using (var reader = await share.OpenAsync(path))
    {
        long start = Stopwatch.GetTimestamp();
        for (int offset = 0; offset < length; offset += size)
        {
            int count = reader.Read(actual, offset, size);
            if (count != size)
                throw new IOException($"Read {count} of {size} bytes at {offset}.");
        }
        readTime = Stopwatch.GetElapsedTime(start);
        if (reader.Position != length || reader.Read(actual, 0, 1) != 0 ||
            !actual.AsSpan(0, length).SequenceEqual(expected.AsSpan(0, length)))
            throw new IOException($"Readback did not match the {length}-byte input.");
    }

    await share.RemoveAsync(path);
    return (writeTime, readTime);
}
