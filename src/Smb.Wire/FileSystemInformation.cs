using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Unicode;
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
        Encoding.Unicode.GetString(bytes[..(bytes.Length & ~1)]);

    /// <summary>Decodes a byte-valued filename using Go's UTF-8 string iteration rules.</summary>
    public static string DecodeUtf8Name(ReadOnlySpan<byte> bytes)
    {
        if (Utf8.IsValid(bytes))
            return Encoding.UTF8.GetString(bytes);

        var name = new StringBuilder(bytes.Length);
        Span<char> chars = stackalloc char[2];
        while (!bytes.IsEmpty)
        {
            if (Rune.DecodeFromUtf8(bytes, out Rune rune, out int consumed) == OperationStatus.Done)
            {
                name.Append(chars[..rune.EncodeToUtf16(chars)]);
                bytes = bytes[consumed..];
            }
            else
            {
                // Go consumes a single byte for each decoding error, including a truncated suffix.
                name.Append('\uFFFD');
                bytes = bytes[1..];
            }
        }
        return name.ToString();
    }

    public static byte[] Utf16ToBytes(string value) => Encoding.Unicode.GetBytes(value);

    public static int AppendFileDirInfo(ArrayBufferWriter<byte> destination, FileInfo information) =>
        AppendDirectoryInformation(destination, information, FileDirInfoMinSize);

    public static int AppendFileFullDirInfo(ArrayBufferWriter<byte> destination, FileInfo information) =>
        AppendDirectoryInformation(destination, information, FileFullDirInfoMinSize);

    public static int AppendFileIdBothDirInfo(ArrayBufferWriter<byte> destination, FileInfo information) =>
        AppendDirectoryInformation(destination, information, FileIdBothDirInfoMinSize);

    public static void SetNextEntryOffset(ArrayBufferWriter<byte> destination, int entryStart, int nextEntryStart) =>
        SetNextEntryOffset(MemoryMarshal.AsMemory(destination.WrittenMemory).Span, entryStart, nextEntryStart);

    public static void SetNextEntryOffset(Span<byte> buffer, int entryStart, int nextEntryStart) =>
        Put32(buffer[entryStart..], unchecked((uint)(nextEntryStart - entryStart)));

    private static int AppendDirectoryInformation(ArrayBufferWriter<byte> destination, FileInfo information, int fixedSize)
    {
        var name = information.Name ?? string.Empty;
        var nameLength = Encoding.Unicode.GetByteCount(name);
        var unpaddedSize = checked(fixedSize + nameLength);
        var size = Align8(unpaddedSize);
        var entryStart = destination.WrittenCount;
        _ = checked(entryStart + size);

        // Go appends the name before filling the fixed fields. Either the name or the
        // padding can grow the buffer while a caller still holds the original storage.
        Reserve(destination, fixedSize);
        destination.Advance(fixedSize);
        if (nameLength != 0)
        {
            Encoding.Unicode.GetBytes(name, destination.GetSpan(nameLength));
            destination.Advance(nameLength);
        }

        var body = MemoryMarshal.AsMemory(destination.WrittenMemory).Span[entryStart..];
        Put64(body[8..16], information.CreationTime);
        Put64(body[16..24], information.LastAccessTime);
        Put64(body[24..32], information.LastWriteTime);
        Put64(body[32..40], information.ChangeTime);
        Put64(body[40..48], information.EndOfFile);
        Put64(body[48..56], information.AllocationSize);
        Put32(body[56..60], information.FileAttributes);
        Put32(body[60..64], (uint)nameLength);
        var padding = size - unpaddedSize;
        if (padding != 0)
        {
            Reserve(destination, padding);
            destination.Advance(padding);
        }
        return entryStart;
    }
}
