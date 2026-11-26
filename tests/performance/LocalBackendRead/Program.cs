using System.Diagnostics;
using System.Runtime.InteropServices;
using Smb.Server.Vfs;

const int KiB = 1024;
const int blockSize = 64 * KiB;
const string name = "read-copy.bin";

if (args.Length != 2 || args[0] is not ("seed" or "measure"))
    throw new ArgumentException("Pass seed or measure followed by the fixture directory.");

string root = args[1];
string path = Path.Combine(root, name);
byte[] source = new byte[blockSize];
new Random(12345).NextBytes(source);
byte[] poison = Array.ConvertAll(source, value => unchecked((byte)~value));

if (args[0] == "seed")
{
    using var fixture = File.Open(path, FileMode.CreateNew);
    fixture.Write(source);
    fixture.Write(poison);
    Console.WriteLine($"runtime={RuntimeInformation.FrameworkDescription} arch={RuntimeInformation.ProcessArchitecture}");
    return;
}

var backend = new LocalBackend(root);
IHandle handle = backend.Open(new(name, CreateDisposition.Open));
try
{
    Read(4 * KiB, 30_000);
    Read(blockSize, 30_000);
    Copy(3_000);

    Print("read", 4 * KiB, 200_000, Read(4 * KiB, 200_000));
    Print("read", blockSize, 150_000, Read(blockSize, 150_000));
    Print("copy", blockSize, 25_000, Copy(25_000));
}
finally
{
    handle.Close();
}

(TimeSpan Elapsed, long Allocated) Read(int size, int calls)
{
    byte[] destination = poison.AsSpan(0, size).ToArray();
    long allocated = GC.GetAllocatedBytesForCurrentThread();
    long start = Stopwatch.GetTimestamp();
    for (int i = 0; i < calls; i++)
    {
        if (handle.Read(0, destination) != size)
            throw new IOException($"Short read on call {i} of the {size}-byte sample.");
    }
    TimeSpan elapsed = Stopwatch.GetElapsedTime(start);
    allocated = GC.GetAllocatedBytesForCurrentThread() - allocated;
    if (!destination.AsSpan().SequenceEqual(source.AsSpan(0, size)))
        throw new IOException($"Incorrect {size}-byte read payload.");
    return (elapsed, allocated);
}

(TimeSpan Elapsed, long Allocated) Copy(int calls)
{
    using (var fixture = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
    {
        fixture.Position = blockSize;
        fixture.Write(poison);
    }

    long allocated = GC.GetAllocatedBytesForCurrentThread();
    long start = Stopwatch.GetTimestamp();
    for (int i = 0; i < calls; i++)
        backend.CopyChunk(name, 0, blockSize, blockSize);
    TimeSpan elapsed = Stopwatch.GetElapsedTime(start);
    allocated = GC.GetAllocatedBytesForCurrentThread() - allocated;

    byte[] bytes = File.ReadAllBytes(path);
    if (bytes.Length != 2 * blockSize || !bytes.AsSpan(0, blockSize).SequenceEqual(source) ||
        !bytes.AsSpan(blockSize).SequenceEqual(source))
        throw new IOException("Incorrect source or destination bytes after same-file copy.");
    return (elapsed, allocated);
}

static void Print(string operation, int size, int calls, (TimeSpan Elapsed, long Allocated) sample) =>
    Console.WriteLine(FormattableString.Invariant(
        $"{operation} {size} {calls} {sample.Elapsed.TotalNanoseconds / calls:F2} {sample.Allocated / (double)calls:F2}"));
