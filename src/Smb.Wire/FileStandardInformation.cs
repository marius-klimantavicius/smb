using System.Buffers;

namespace Smb.Wire;

public sealed class FileStandardInformation
{
    public ulong AllocationSize { get; set; }
    public ulong EndOfFile { get; set; }
    public uint NumberOfLinks { get; set; }
    public byte DeletePending { get; set; }
    public byte Directory { get; set; }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        const int size = 24;

        var o = WireEncoding.Reserve(destination, size);
        WireEncoding.Put64(o[0..8], AllocationSize);
        WireEncoding.Put64(o[8..16], EndOfFile);
        WireEncoding.Put32(o[16..20], NumberOfLinks);
        o[20] = DeletePending;
        o[21] = Directory;
        destination.Advance(size);
    }
}