using System.Buffers;
using System.Runtime.InteropServices;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public struct FileInfo
{
    public string? Name { get; set; }
    public ulong EndOfFile { get; set; }
    public ulong AllocationSize { get; set; }
    public uint FileAttributes { get; set; }
    public ulong CreationTime { get; set; }
    public ulong LastAccessTime { get; set; }
    public ulong LastWriteTime { get; set; }
    public ulong ChangeTime { get; set; }
}

public static class FileSystemInformation
{
    public static string Utf16FromBytes(ReadOnlySpan<byte> bytes) =>
        string.Create(bytes.Length / 2, bytes, static (destination, source) =>
        {
            // The reference decodes each 16-bit code unit independently.
            for (var i = 0; i < destination.Length; i++)
            {
                var unit = (char)U16(source[(i * 2)..]);
                destination[i] = char.IsSurrogate(unit) ? '\uFFFD' : unit;
            }
        });

    public static byte[] Utf16ToBytes(string value)
    {
        var characters = value.AsSpan();
        if (BitConverter.IsLittleEndian && !characters.ContainsAnyInRange('\uD800', '\uDFFF'))
        {
            var bytes = new byte[checked(value.Length * 2)];
            MemoryMarshal.AsBytes(characters).CopyTo(bytes);
            return bytes;
        }

        var result = new byte[EncodedLength(value)];
        EncodeName(value, result);
        return result;
    }

    public static int AppendFileDirInfo(ArrayBufferWriter<byte> destination, FileInfo information) =>
        AppendDirectoryInformation(destination, information, FileDirInfoMinSize);

    public static int AppendFileIdBothDirInfo(ArrayBufferWriter<byte> destination, FileInfo information) =>
        AppendDirectoryInformation(destination, information, FileIdBothDirInfoMinSize);

    public static void SetNextEntryOffset(ArrayBufferWriter<byte> destination, int entryStart, int nextEntryStart) =>
        SetNextEntryOffset(MemoryMarshal.AsMemory(destination.WrittenMemory).Span, entryStart, nextEntryStart);

    public static void SetNextEntryOffset(Span<byte> buffer, int entryStart, int nextEntryStart) =>
        Put32(buffer[entryStart..], unchecked((uint)(nextEntryStart - entryStart)));

    private static int AppendDirectoryInformation(ArrayBufferWriter<byte> destination, FileInfo information, int fixedSize)
    {
        var name = information.Name ?? string.Empty;
        var nameLength = EncodedLength(name);
        var size = Align8(checked(fixedSize + nameLength));
        var entryStart = destination.WrittenCount;
        var body = Reserve(destination, size);
        Put64(body[8..16], information.CreationTime);
        Put64(body[16..24], information.LastAccessTime);
        Put64(body[24..32], information.LastWriteTime);
        Put64(body[32..40], information.ChangeTime);
        Put64(body[40..48], information.EndOfFile);
        Put64(body[48..56], information.AllocationSize);
        Put32(body[56..60], information.FileAttributes);
        Put32(body[60..64], (uint)nameLength);
        EncodeName(name, body[fixedSize..]);
        destination.Advance(size);
        return entryStart;
    }

    private static int EncodedLength(string value)
    {
        var count = 0;
        foreach (var rune in value.EnumerateRunes())
            count++;

        return checked(count * 2);
    }

    private static void EncodeName(string value, Span<byte> destination)
    {
        foreach (var rune in value.EnumerateRunes())
        {
            // The reference truncates each Unicode scalar to a single 16-bit unit.
            Put16(destination, unchecked((ushort)rune.Value));
            destination = destination[2..];
        }
    }
}
