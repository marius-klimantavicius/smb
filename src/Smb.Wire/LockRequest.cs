using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class LockRequest
{
    public LockElement[] Locks { get; set; } = [];
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        const int elementsOffset = 24;
        const int elementSize = 24;
        const int structureSizeWithOneElement = elementsOffset + elementSize;
        if (message.Length < WireConstants.HeaderSize + structureSizeWithOneElement)
            ThrowShortRequest();

        var body = message.Span[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(body[..2]);
        if (structureSize != structureSizeWithOneElement)
            ThrowBadStructureSize(structureSize);

        var count = WireEncoding.U16(body[2..4]);
        if (count == 0 || elementsOffset + count * elementSize > body.Length)
            ThrowInvalidLockCount(count);

        FileId = new WireId(body[8..24]);

        Locks = new LockElement[count];
        for (var i = 0; i < count; i++)
        {
            var element = body[(elementsOffset + i * elementSize)..];
            Locks[i] = new LockElement
            {
                Offset = WireEncoding.U64(element[..8]),
                Length = WireEncoding.U64(element[8..16]),
                Flags = WireEncoding.U32(element[16..20]),
            };
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: lock needs {WireConstants.HeaderSize + structureSizeWithOneElement} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort structureSize) => throw new WireFormatException($"wire: lock StructureSize = {structureSize}, want {structureSizeWithOneElement}");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidLockCount(ushort count) => throw new WireFormatException($"wire: lock: invalid lock count {count}");
    }
}