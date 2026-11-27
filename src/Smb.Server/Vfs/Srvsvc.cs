using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Runtime.InteropServices;
using System.Text;

namespace Smb.Server.Vfs;

/// <summary>SRVSVC binding and level-one share enumeration over a named pipe.</summary>
public static class Srvsvc
{
    private const uint DiskShareType = 0;
    private const uint IpcShareType = 3;
    private const uint SpecialShare = 0x80000000;

    /// <summary>
    /// Creates a handler over the original share range. Arrays, array segments and immutable array
    /// builders retain the captured storage. Other lists provide their current accessible entries.
    /// </summary>
    public static PipeHandler CreateHandler(IReadOnlyList<(string Name, string Remark)>? shares) =>
        CreateHandler(shares, null);

    // The default server adds IPC$ before the entries described by registrations.
    internal static PipeHandler CreateHandler(IReadOnlyList<(string Name, string Remark)>? shares,
        IReadOnlyList<IShare>? registrations)
    {
        if (shares is null or ImmutableArray<(string, string)> { IsDefault: true })
            shares = [];
        if (shares is ImmutableArray<(string Name, string Remark)>.Builder builder)
        {
            ReadOnlyMemory<(string Name, string Remark)> storage = ImmutableCollectionsMarshal.AsMemory(builder);
            if (MemoryMarshal.TryGetArray(storage, out var segment))
                shares = segment;
        }
        int initialCount = shares.Count;
        return request => Handle(request, shares, initialCount, registrations);
    }

    private static byte[] Handle(ReadOnlySpan<byte> request, IReadOnlyList<(string Name, string Remark)> shares,
        int initialCount, IReadOnlyList<IShare>? registrations)
    {
        if (request.Length < 16)
            return BuildFault(0);

        uint callId = BinaryPrimitives.ReadUInt32LittleEndian(request[12..]);
        return request[2] switch
        {
            0x0B => BuildBindAck(callId),
            0x00 when request.Length >= 24 && BinaryPrimitives.ReadUInt16LittleEndian(request[22..]) == 15
                => BuildResponse(callId, BuildShareEnumeration(shares, Math.Min(initialCount, shares.Count), registrations)),
            _ => BuildFault(callId)
        };
    }

    private static byte[] BuildBindAck(uint callId)
    {
        ReadOnlySpan<byte> secondaryAddress = @"\PIPE\srvsvc"u8;
        const int addressOffset = 26;
        int addressLength = secondaryAddress.Length + 1;
        int resultListOffset = (addressOffset + addressLength + 3) & ~3;
        byte[] pdu = BuildPdu(resultListOffset + 28, 0x0C, callId);
        BinaryPrimitives.WriteUInt16LittleEndian(pdu.AsSpan(16), 5840);
        BinaryPrimitives.WriteUInt16LittleEndian(pdu.AsSpan(18), 5840);
        BinaryPrimitives.WriteUInt32LittleEndian(pdu.AsSpan(20), 0x53B6);
        BinaryPrimitives.WriteUInt16LittleEndian(pdu.AsSpan(24), (ushort)addressLength);
        secondaryAddress.CopyTo(pdu.AsSpan(addressOffset));

        Span<byte> resultList = pdu.AsSpan(resultListOffset);
        resultList[0] = 1;
        ReadOnlySpan<byte> transferSyntax =
            [0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60];
        transferSyntax.CopyTo(resultList[8..]);
        BinaryPrimitives.WriteUInt32LittleEndian(resultList[24..], 2);
        return pdu;
    }

    private static byte[] BuildResponse(uint callId, byte[] stub)
    {
        int padding = (4 - stub.Length) & 3;
        byte[] pdu = BuildPdu(24 + stub.Length + padding, 0x02, callId);
        BinaryPrimitives.WriteUInt32LittleEndian(pdu.AsSpan(16), (uint)stub.Length);
        stub.CopyTo(pdu, 24);
        return pdu;
    }

    private static byte[] BuildFault(uint callId)
    {
        byte[] pdu = BuildPdu(32, 0x03, callId);
        BinaryPrimitives.WriteUInt32LittleEndian(pdu.AsSpan(16), 20);
        BinaryPrimitives.WriteUInt32LittleEndian(pdu.AsSpan(24), 0x06E4);
        return pdu;
    }

    private static byte[] BuildPdu(int length, byte type, uint callId)
    {
        byte[] pdu = new byte[length];
        pdu[0] = 5;
        pdu[2] = type;
        pdu[3] = 0x03;
        pdu[4] = 0x10;
        BinaryPrimitives.WriteUInt16LittleEndian(pdu.AsSpan(8), (ushort)length);
        BinaryPrimitives.WriteUInt32LittleEndian(pdu.AsSpan(12), callId);
        return pdu;
    }

    private static byte[] BuildShareEnumeration(IReadOnlyList<(string Name, string Remark)> shares, int count,
        IReadOnlyList<IShare>? registrations)
    {
        using var ndr = new MemoryStream();
        using var writer = new BinaryWriter(ndr);
        uint reference = 0x00020000;

        writer.Write(1u);
        writer.Write(1u);
        WriteReference();
        writer.Write((uint)count);
        if (count == 0)
        {
            writer.Write(0u);
        }
        else
        {
            WriteReference();
            writer.Write((uint)count);
        }

        // The fixed-size records precede the deferred NDR strings. Backfill each type while
        // writing its strings so mutable lists are read only once per entry.
        int recordsOffset = (int)ndr.Position;
        for (int i = 0; i < count; i++)
        {
            WriteReference();
            writer.Write(DiskShareType);
            WriteReference();
        }
        for (int i = 0; i < count; i++)
        {
            var (name, remark) = shares[i];
            uint shareType = DiskShareType;
            if (registrations is null ? name == "IPC$" : i == 0)
                shareType = IpcShareType | SpecialShare;
            else if (registrations?[i - 1].Backend is PipeBackend)
                shareType = IpcShareType;
            if (shareType != DiskShareType)
                BinaryPrimitives.WriteUInt32LittleEndian(ndr.GetBuffer().AsSpan(recordsOffset + i * 12 + 4), shareType);
            WriteString(name);
            WriteString(remark);
        }
        writer.Write((uint)count); // TotalEntries
        writer.Write(0u); // Null resume handle
        writer.Write(0u); // NERR_Success
        return ndr.ToArray();

        void WriteReference()
        {
            writer.Write(reference);
            reference += 4;
        }

        void WriteString(string? value)
        {
            byte[] bytes = Encoding.Unicode.GetBytes(value ?? string.Empty);
            uint units = (uint)(bytes.Length / 2 + 1);
            writer.Write(units);
            writer.Write(0u);
            writer.Write(units);
            writer.Write(bytes);
            writer.Write((ushort)0);
            while ((ndr.Length & 3) != 0)
                writer.Write((byte)0);
        }
    }
}
