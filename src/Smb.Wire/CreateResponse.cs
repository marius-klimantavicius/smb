using System.Buffers;

namespace Smb.Wire;

public sealed class CreateResponse
{
    public byte OplockLevel { get; set; }
    public byte Flags { get; set; }
    public uint CreateAction { get; set; }
    public ulong CreationTime { get; set; }
    public ulong LastAccessTime { get; set; }
    public ulong LastWriteTime { get; set; }
    public ulong ChangeTime { get; set; }
    public ulong AllocationSize { get; set; }
    public ulong EndOfFile { get; set; }
    public uint FileAttributes { get; set; }
    public WireId FileId { get; set; }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        const int size = 89;

        var b = WireEncoding.Reserve(destination, size);
        WireEncoding.Put16(b[0..2], 89);
        b[2] = OplockLevel;
        b[3] = Flags;
        WireEncoding.Put32(b[4..8], CreateAction);
        WireEncoding.Put64(b[8..16], CreationTime);
        WireEncoding.Put64(b[16..24], LastAccessTime);
        WireEncoding.Put64(b[24..32], LastWriteTime);
        WireEncoding.Put64(b[32..40], ChangeTime);
        WireEncoding.Put64(b[40..48], AllocationSize);
        WireEncoding.Put64(b[48..56], EndOfFile);
        WireEncoding.Put32(b[56..60], FileAttributes);

        var fileId = FileId;
        ((ReadOnlySpan<byte>)fileId).CopyTo(b[64..80]);
        destination.Advance(size);
    }
}