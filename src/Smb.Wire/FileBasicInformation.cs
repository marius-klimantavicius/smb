using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class FileBasicInformation
{
    public ulong CreationTime { get; set; }
    public ulong LastAccessTime { get; set; }
    public ulong LastWriteTime { get; set; }
    public ulong ChangeTime { get; set; }
    public uint FileAttributes { get; set; }

    public void Parse(ReadOnlySpan<byte> b)
    {
        if (b.Length < 40)
            ThrowShortInformation();

        CreationTime = WireEncoding.U64(b[0..8]);
        LastAccessTime = WireEncoding.U64(b[8..16]);
        LastWriteTime = WireEncoding.U64(b[16..24]);
        ChangeTime = WireEncoding.U64(b[24..32]);
        FileAttributes = WireEncoding.U32(b[32..36]);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortInformation() => throw new WireFormatException("wire: FileBasicInformation needs 40 bytes");
    }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        const int size = 40;

        var o = WireEncoding.Reserve(destination, size);
        WireEncoding.Put64(o[0..8], CreationTime);
        WireEncoding.Put64(o[8..16], LastAccessTime);
        WireEncoding.Put64(o[16..24], LastWriteTime);
        WireEncoding.Put64(o[24..32], ChangeTime);
        WireEncoding.Put32(o[32..36], FileAttributes);
        destination.Advance(size);
    }
}