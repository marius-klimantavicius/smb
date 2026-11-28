using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public sealed class CreateRequest
{
    public byte RequestedOplockLevel { get; set; }
    public uint DesiredAccess { get; set; }
    public uint FileAttributes { get; set; }
    public uint ShareAccess { get; set; }
    public uint CreateDisposition { get; set; }
    public uint CreateOptions { get; set; }
    public ReadOnlyMemory<byte> Name { get; set; }

    public void Parse(ReadOnlyMemory<byte> message) => Name = message[ParseFields(message.Span)];

    /// <summary>Parses a CREATE request and returns its encoded name in the caller's writable packet.</summary>
    public Memory<byte> ParseWithNameView(Memory<byte> message)
    {
        var name = message[ParseFields(message.Span)];
        Name = name;
        return name;
    }

    private Range ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize + 57)
            throw new WireFormatException($"wire: create needs {HeaderSize + 57} bytes, got {bytes.Length}");
        var body = bytes[HeaderSize..];
        var structureSize = U16(body[..2]);
        if (structureSize != 57)
            throw new WireFormatException($"wire: create StructureSize = {structureSize}, want 57");
        RequestedOplockLevel = body[3];
        DesiredAccess = U32(body[24..28]);
        FileAttributes = U32(body[28..32]);
        ShareAccess = U32(body[32..36]);
        CreateDisposition = U32(body[36..40]);
        CreateOptions = U32(body[40..44]);
        var nameOffset = (int)U16(body[44..46]);
        var nameLength = (int)U16(body[46..48]);
        if (nameOffset + nameLength > bytes.Length)
            throw new WireFormatException("wire: create name out of range");
        return nameOffset..(nameOffset + nameLength);
    }
}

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
        var b = Reserve(destination, size);
        Put16(b[0..2], 89);
        b[2] = OplockLevel;
        b[3] = Flags;
        Put32(b[4..8], CreateAction);
        Put64(b[8..16], CreationTime);
        Put64(b[16..24], LastAccessTime);
        Put64(b[24..32], LastWriteTime);
        Put64(b[32..40], ChangeTime);
        Put64(b[40..48], AllocationSize);
        Put64(b[48..56], EndOfFile);
        Put32(b[56..60], FileAttributes);
        var fileId = FileId;
        ((ReadOnlySpan<byte>)fileId).CopyTo(b[64..80]);
        destination.Advance(size);
    }
}

public sealed class CloseRequest
{
    public ushort Flags { get; set; }
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        var bytes = message.Span;
        if (bytes.Length < HeaderSize + 24)
            throw new WireFormatException($"wire: close needs {HeaderSize + 24} bytes");
        var b = bytes[HeaderSize..];
        var structureSize = U16(b[0..2]);
        if (structureSize != 24)
            throw new WireFormatException($"wire: close StructureSize = {structureSize}, want 24");
        Flags = U16(b[2..4]);
        FileId = new WireId(b[8..24]);
    }
}

public sealed class CloseResponse
{
    public ushort Flags { get; set; }
    public ulong CreationTime { get; set; }
    public ulong LastAccessTime { get; set; }
    public ulong LastWriteTime { get; set; }
    public ulong ChangeTime { get; set; }
    public ulong AllocationSize { get; set; }
    public ulong EndOfFile { get; set; }
    public uint FileAttributes { get; set; }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        const int size = 60;
        var b = Reserve(destination, size);
        Put16(b[0..2], 60);
        Put16(b[2..4], Flags);
        Put64(b[8..16], CreationTime);
        Put64(b[16..24], LastAccessTime);
        Put64(b[24..32], LastWriteTime);
        Put64(b[32..40], ChangeTime);
        Put64(b[40..48], AllocationSize);
        Put64(b[48..56], EndOfFile);
        Put32(b[56..60], FileAttributes);
        destination.Advance(size);
    }
}

public sealed class ReadRequest
{
    public uint Length { get; set; }
    public ulong Offset { get; set; }
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        var bytes = message.Span;
        if (bytes.Length < HeaderSize + 49)
            ThrowShortRequest();
        var b = bytes[HeaderSize..];
        var structureSize = U16(b[0..2]);
        if (structureSize != 49)
            ThrowBadStructureSize(structureSize);
        Length = U32(b[4..8]);
        Offset = U64(b[8..16]);
        FileId = new WireId(b[16..32]);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: read needs {HeaderSize + 49} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort size) => throw new WireFormatException($"wire: read StructureSize = {size}, want 49");
    }
}

public sealed class WriteRequest
{
    public uint Length { get; set; }
    public ulong Offset { get; set; }
    public WireId FileId { get; set; }
    public ReadOnlyMemory<byte> Data { get; set; }

    public void Parse(ReadOnlyMemory<byte> message) => Data = message[ParseFields(message.Span)];

    /// <summary>Parses the request and returns its payload as writable memory in the supplied packet.</summary>
    public Memory<byte> ParseWithDataView(Memory<byte> message)
    {
        var payload = message[ParseFields(message.Span)];
        Data = payload;
        return payload;
    }

    private Range ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize + 49)
            ThrowShortRequest();
        var b = bytes[HeaderSize..];
        var structureSize = U16(b[0..2]);
        if (structureSize != 49)
            ThrowBadStructureSize(structureSize);
        var dataOffset = (int)U16(b[2..4]);
        Length = U32(b[4..8]);
        Offset = U64(b[8..16]);
        FileId = new WireId(b[16..32]);
        if (dataOffset + Length > bytes.Length)
            ThrowDataOutOfRange();
        return dataOffset..(dataOffset + (int)Length);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: write needs {HeaderSize + 49} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort size) => throw new WireFormatException($"wire: write StructureSize = {size}, want 49");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowDataOutOfRange() => throw new WireFormatException("wire: write data out of range");
    }
}

public sealed class QueryDirectoryRequest
{
    public byte FileInformationClass { get; set; }
    public byte Flags { get; set; }
    public uint FileIndex { get; set; }
    public WireId FileId { get; set; }
    public ReadOnlyMemory<byte> FileName { get; set; }
    public uint OutputBufferLength { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        if (ParseFields(message.Span) is Range range)
            FileName = message[range];
    }

    /// <summary>Parses the request and returns the search pattern in the caller's writable packet.</summary>
    /// <remarks>Returns null when this request supplies no usable pattern. FileName then retains its previous value.</remarks>
    public Memory<byte>? ParseWithFileNameView(Memory<byte> message)
    {
        if (ParseFields(message.Span) is not Range range)
            return null;
        var name = message[range];
        FileName = name;
        return name;
    }

    private Range? ParseFields(ReadOnlySpan<byte> bytes)
    {
        const int fixedSize = HeaderSize + 32;
        if (bytes.Length < fixedSize)
            throw new WireFormatException($"wire: query_directory needs {fixedSize} bytes");
        var b = bytes[HeaderSize..];
        var structureSize = U16(b[0..2]);
        if (structureSize != 33)
            throw new WireFormatException($"wire: query_directory StructureSize = {structureSize}, want 33");
        FileInformationClass = b[2];
        Flags = b[3];
        FileIndex = U32(b[4..8]);
        FileId = new WireId(b[8..24]);
        var nameOffset = (int)U16(b[24..26]);
        var nameLength = (int)U16(b[26..28]);
        OutputBufferLength = U32(b[28..32]);
        if (nameLength != 0 && bytes.Length == fixedSize)
            throw new WireFormatException("wire: query_directory search pattern is missing");
        if (nameLength > 0 && nameOffset + nameLength <= bytes.Length)
            return nameOffset..(nameOffset + nameLength);
        return null;
    }
}

public sealed class QueryInfoRequest
{
    public byte InfoType { get; set; }
    public byte FileInfoClass { get; set; }
    public uint OutputBufferLength { get; set; }
    public uint AdditionalInfo { get; set; }
    public uint Flags { get; set; }
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        var bytes = message.Span;
        const int fixedSize = 40;
        if (bytes.Length < HeaderSize + fixedSize)
            throw new WireFormatException($"wire: query_info needs {HeaderSize + fixedSize} bytes");
        var b = bytes[HeaderSize..];
        var structureSize = U16(b[0..2]);
        if (structureSize != 41)
            throw new WireFormatException($"wire: query_info StructureSize = {structureSize}, want 41");
        if (b.Length == fixedSize && U32(b[12..16]) != 0)
            throw new WireFormatException("wire: query_info input buffer missing");
        InfoType = b[2];
        FileInfoClass = b[3];
        OutputBufferLength = U32(b[4..8]);
        AdditionalInfo = U32(b[16..20]);
        Flags = U32(b[20..24]);
        FileId = new WireId(b[24..40]);
    }
}

public sealed class SetInfoRequest
{
    public byte InfoType { get; set; }
    public byte FileInfoClass { get; set; }
    public ReadOnlyMemory<byte> Buffer { get; set; }
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message) => Buffer = message[ParseFields(message.Span)];

    /// <summary>Parses the full request and returns its information buffer as writable memory in the supplied packet.</summary>
    /// <remarks>
    /// An empty buffer still starts at the declared offset. The returned view stays with the supplied packet
    /// when this request is parsed again. Keep the packet storage available while using the view.
    /// </remarks>
    public Memory<byte> ParseWithBufferView(Memory<byte> message)
    {
        var buffer = message[ParseFields(message.Span)];
        Buffer = buffer;
        return buffer;
    }

    private Range ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize + 33)
            throw new WireFormatException($"wire: set_info needs {HeaderSize + 33} bytes");
        var b = bytes[HeaderSize..];
        var structureSize = U16(b[0..2]);
        if (structureSize != 33)
            throw new WireFormatException($"wire: set_info StructureSize = {structureSize}, want 33");
        InfoType = b[2];
        FileInfoClass = b[3];
        var bufferLength = (long)U32(b[4..8]);
        var bufferOffset = (int)U16(b[8..10]);
        if (bufferOffset + bufferLength > bytes.Length)
            throw new WireFormatException("wire: set_info buffer out of range");
        FileId = new WireId(b[16..32]);
        return bufferOffset..(bufferOffset + (int)bufferLength);
    }
}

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
            throw new WireFormatException("wire: FileBasicInformation needs 40 bytes");
        CreationTime = U64(b[0..8]);
        LastAccessTime = U64(b[8..16]);
        LastWriteTime = U64(b[16..24]);
        ChangeTime = U64(b[24..32]);
        FileAttributes = U32(b[32..36]);
    }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        const int size = 40;
        var o = Reserve(destination, size);
        Put64(o[0..8], CreationTime);
        Put64(o[8..16], LastAccessTime);
        Put64(o[16..24], LastWriteTime);
        Put64(o[24..32], ChangeTime);
        Put32(o[32..36], FileAttributes);
        destination.Advance(size);
    }
}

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
        var o = Reserve(destination, size);
        Put64(o[0..8], AllocationSize);
        Put64(o[8..16], EndOfFile);
        Put32(o[16..20], NumberOfLinks);
        o[20] = DeletePending;
        o[21] = Directory;
        destination.Advance(size);
    }
}

public struct LockElement
{
    public ulong Offset { get; set; }
    public ulong Length { get; set; }
    public uint Flags { get; set; }
}

public sealed class LockRequest
{
    public LockElement[] Locks { get; set; } = [];
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        const int elementsOffset = 24;
        const int elementSize = 24;
        const int structureSizeWithOneElement = elementsOffset + elementSize;
        if (message.Length < HeaderSize + structureSizeWithOneElement)
            throw new WireFormatException($"wire: lock needs {HeaderSize + structureSizeWithOneElement} bytes");

        var body = message.Span[HeaderSize..];
        var structureSize = U16(body[..2]);
        if (structureSize != structureSizeWithOneElement)
            throw new WireFormatException($"wire: lock StructureSize = {structureSize}, want {structureSizeWithOneElement}");

        var count = U16(body[2..4]);
        if (count == 0 || elementsOffset + count * elementSize > body.Length)
            throw new WireFormatException($"wire: lock: invalid lock count {count}");
        FileId = new WireId(body[8..24]);

        Locks = new LockElement[count];
        for (var i = 0; i < count; i++)
        {
            var element = body[(elementsOffset + i * elementSize)..];
            Locks[i] = new LockElement
            {
                Offset = U64(element[..8]),
                Length = U64(element[8..16]),
                Flags = U32(element[16..20]),
            };
        }
    }
}

public sealed class IoctlRequest
{
    public uint CtlCode { get; set; }
    public WireId FileId { get; set; }
    public ReadOnlyMemory<byte> Input { get; set; }
    public uint MaxOutputResponse { get; set; }
    public uint Flags { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        if (ParseFields(message.Span) is Range range)
            Input = message[range];
    }

    /// <summary>Parses the full request and returns its input as writable memory in the supplied packet.</summary>
    /// <returns>The declared input slice, or null if the input is omitted or out of range.</returns>
    /// <remarks>
    /// Omitted or out-of-range input leaves <see cref="Input"/> unchanged. A returned input slice stays with
    /// the supplied packet when this request is parsed again. Keep the packet storage available while using the view.
    /// </remarks>
    public Memory<byte>? ParseWithInputView(Memory<byte> message)
    {
        if (ParseFields(message.Span) is not Range range)
            return null;

        var input = message[range];
        Input = input;
        return input;
    }

    private Range? ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize + 57)
            throw new WireFormatException($"wire: ioctl needs {HeaderSize + 57} bytes");
        var b = bytes[HeaderSize..];
        var structureSize = U16(b[0..2]);
        if (structureSize != 57)
            throw new WireFormatException($"wire: ioctl StructureSize = {structureSize}, want 57");
        CtlCode = U32(b[4..8]);
        FileId = new WireId(b[8..24]);
        var inputOffset = (long)U32(b[24..28]);
        var inputLength = (long)U32(b[28..32]);
        MaxOutputResponse = U32(b[40..44]);
        Flags = U32(b[44..48]);
        if (inputLength > 0 && inputOffset + inputLength <= bytes.Length)
            return (int)inputOffset..(int)(inputOffset + inputLength);

        return null;
    }
}
