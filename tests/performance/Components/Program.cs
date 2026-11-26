using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Smb.Cryptography;
using Smb.Wire;
using static Smb.Wire.WireConstants;

const int packetSize = 256;
const int payloadSize = 4096;
const ulong sessionId = 1;
const string fileName = "hello-world-test.txt";
var key = new byte[16];

Console.WriteLine($"Managed runtime: {RuntimeInformation.FrameworkDescription} ({RuntimeInformation.ProcessArchitecture})");

if (args is ["--signing", ..])
{
    foreach (string size in args.Skip(1))
        MeasureSigning(key, int.Parse(size, System.Globalization.CultureInfo.InvariantCulture), suffix: size);
    return;
}

using (var cipher = new SmbTransformCipher(key, SmbCipherAlgorithm.Aes128Ccm))
{
    var message = new byte[payloadSize];
    Measure("Seal", iterations =>
    {
        byte[] transform = [];
        for (var i = 0; i < iterations; i++)
            transform = cipher.Seal(message, sessionId);
        return transform;
    }, transform =>
    {
        Require(cipher.Open(transform).Span.SequenceEqual(message), "seal round trip");
    }, payloadSize);

    byte[] sealedMessage = cipher.Seal(message, sessionId);
    var buffer = new byte[sealedMessage.Length];
    Measure("Open", iterations =>
    {
        Memory<byte> plaintext = default;
        for (var i = 0; i < iterations; i++)
        {
            sealedMessage.AsSpan().CopyTo(buffer);
            plaintext = cipher.Open(buffer);
        }
        return plaintext;
    }, plaintext => Require(plaintext.Span.SequenceEqual(message), "open plaintext"), payloadSize);
}

Measure("DeriveKey", iterations =>
{
    byte[] derived = [];
    for (var i = 0; i < iterations; i++)
        derived = SmbKeyDerivation.DeriveServerEncryptionKey(key);
    return derived;
}, derived => Require(derived.Length == 16, "server encryption key length"));

MeasureSigning(key, packetSize);

Measure("DeriveSigningKey", iterations =>
{
    byte[] derived = [];
    for (var i = 0; i < iterations; i++)
        derived = SmbKeyDerivation.DeriveSigningKey(key);
    return derived;
}, derived => Require(derived.Length == 16, "signing key length"));

var readReply = Header.Create(CmdRead);
readReply.Credit = 1;
readReply.Flags = FlagServerToRedir;
readReply.MessageId = 42;
readReply.SessionId = sessionId;
var headerDestination = new ArrayBufferWriter<byte>(packetSize);
Measure("HeaderEncode", iterations =>
{
    for (var i = 0; i < iterations; i++)
    {
        headerDestination.ResetWrittenCount();
        readReply.Append(headerDestination);
    }
    return headerDestination.WrittenMemory;
}, bytes =>
{
    var header = new Header();
    header.Parse(bytes.Span);
    Require(bytes.Length == HeaderSize && header.Command == CmdRead && header.Credit == 1 &&
        header.Flags == FlagServerToRedir && header.MessageId == 42 && header.SessionId == sessionId,
        "encoded READ reply header");
});

var headerBytes = new byte[HeaderSize];
Header.Create(CmdRead).EncodeAt(headerBytes);
var parsed = new Header();
Measure("HeaderParse", iterations =>
{
    for (var i = 0; i < iterations; i++)
        parsed.Parse(headerBytes);
    return parsed;
}, header => Require(header.StructureSize == HeaderSize && header.Command == CmdRead, "parsed READ header"));

var readDestination = new ArrayBufferWriter<byte>(65536);
Measure("ReadResponseAlloc", iterations =>
{
    Memory<byte> response = default;
    for (var i = 0; i < iterations; i++)
    {
        readDestination.ResetWrittenCount();
        response = WireResponses.ReadResponseAlloc(readDestination, payloadSize);
    }
    return response;
}, response =>
{
    Span<byte> bytes = response.Span;
    Require(WireResponses.ReadResponseData(bytes).Length == payloadSize &&
        BinaryPrimitives.ReadUInt16LittleEndian(bytes) == 17 &&
        BinaryPrimitives.ReadUInt16LittleEndian(bytes[2..]) == 16 &&
        BinaryPrimitives.ReadUInt32LittleEndian(bytes[4..]) == payloadSize, "reserved READ response");
}, payloadSize);

byte[] encodedName = FileSystemInformation.Utf16ToBytes(fileName);
Measure("UTF16FromBytes", iterations =>
{
    string decoded = "";
    for (var i = 0; i < iterations; i++)
        decoded = FileSystemInformation.Utf16FromBytes(encodedName);
    return decoded;
}, decoded => Require(decoded == fileName, "decoded file name"));

Measure("UTF16ToBytes", iterations =>
{
    byte[] encoded = [];
    for (var i = 0; i < iterations; i++)
        encoded = FileSystemInformation.Utf16ToBytes(fileName);
    return encoded;
}, encoded => Require(encoded.AsSpan().SequenceEqual(encodedName), "encoded file name"));

static void Measure<T>(string name, Func<int, T> run, Action<T>? validate = null, int payloadBytes = 0)
{
    var iterations = 1024;
    TimeSpan warmup;
    while (true)
    {
        long start = Stopwatch.GetTimestamp();
        run(iterations);
        warmup = Stopwatch.GetElapsedTime(start);
        if (warmup.TotalMilliseconds >= 200)
            break;
        iterations = checked(iterations * 2);
    }

    iterations = Math.Max(1, (int)Math.Ceiling(iterations * (300 / warmup.TotalMilliseconds)));
    long beforeBytes = GC.GetAllocatedBytesForCurrentThread();
    long beforeTime = Stopwatch.GetTimestamp();
    T result = run(iterations);
    TimeSpan elapsed = Stopwatch.GetElapsedTime(beforeTime);
    long allocated = GC.GetAllocatedBytesForCurrentThread() - beforeBytes;
    validate?.Invoke(result);

    double nanoseconds = elapsed.TotalNanoseconds / iterations;
    Console.Write(FormattableString.Invariant($"Benchmark{name}\t{iterations}\t{nanoseconds:F2} ns/op"));
    if (payloadBytes > 0)
        Console.Write(FormattableString.Invariant($"\t{payloadBytes * 1000 / nanoseconds:F2} MB/s"));
    Console.WriteLine(FormattableString.Invariant($"\t{(double)allocated / iterations:F2} B/op"));
}

static void MeasureSigning(byte[] key, int packetSize, string suffix = "")
{
    using var signer = new SmbSigner(key, SmbSigningAlgorithm.AesCmac);
    var packet = new byte[packetSize];
    packet[0] = 0xfe;
    Measure($"Sign{suffix}", iterations =>
    {
        for (var i = 0; i < iterations; i++)
        {
            packet[48] = 0;
            packet[49] = 0;
            signer.Sign(packet);
        }
        return packet;
    }, signed => Require(signer.Verify(signed), "generated signature"), packetSize);

    var signedPacket = new byte[packetSize];
    signedPacket[0] = 0xfe;
    signer.Sign(signedPacket);
    Measure($"Verify{suffix}", iterations =>
    {
        for (var i = 0; i < iterations; i++)
            Require(signer.Verify(signedPacket), "signature verification");
        return signedPacket;
    }, payloadBytes: packetSize);
}

static void Require(bool condition, string description)
{
    if (!condition)
        throw new InvalidOperationException($"Unexpected benchmark result: {description}");
}
