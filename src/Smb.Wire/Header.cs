using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public sealed class Header
{
    private const uint Smb2ProtocolValue = 0x424D53FE;

    public uint ProtocolId { get; set; }
    public ushort StructureSize { get; set; }
    public ushort CreditCharge { get; set; }
    public uint Status { get; set; }
    public ushort Command { get; set; }
    public ushort Credit { get; set; }
    public uint Flags { get; set; }
    public uint NextCommand { get; set; }
    public ulong MessageId { get; set; }
    public ulong AsyncId { get; set; }
    public uint TreeId { get; set; }
    public ulong SessionId { get; set; }
    public WireId Signature { get; set; }

    public bool IsResponse => (Flags & FlagServerToRedir) != 0;

    public static Header Create(ushort command) =>
        new Header
    {
        ProtocolId = Smb2ProtocolValue,
        StructureSize = HeaderSize,
        Command = command,
    };

    public void Append(ArrayBufferWriter<byte> destination)
    {
        EncodeAt(destination.GetSpan(HeaderSize));
        destination.Advance(HeaderSize);
    }

    public void EncodeAt(Span<byte> destination)
    {
        Put32(destination[..4], Smb2ProtocolValue);
        Put16(destination[4..6], HeaderSize);
        Put16(destination[6..8], CreditCharge);
        Put32(destination[8..12], Status);
        Put16(destination[12..14], Command);
        Put16(destination[14..16], Credit);
        Put32(destination[16..20], Flags);
        Put32(destination[20..24], NextCommand);
        Put64(destination[24..32], MessageId);
        if ((Flags & FlagAsyncCommand) != 0)
            Put64(destination[32..40], AsyncId);
        else
        {
            Put32(destination[32..36], 0);
            Put32(destination[36..40], TreeId);
        }

        Put64(destination[40..48], SessionId);
        var signature = Signature;
        ((ReadOnlySpan<byte>)signature).CopyTo(destination[48..64]);
    }

    public void Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize)
            ThrowShortHeader(bytes.Length);

        if (U32(bytes[..4]) != Smb2ProtocolValue)
            ThrowBadProtocolId();

        ProtocolId = Smb2ProtocolValue;
        StructureSize = U16(bytes[4..6]);
        CreditCharge = U16(bytes[6..8]);
        Status = U32(bytes[8..12]);
        Command = U16(bytes[12..14]);
        Credit = U16(bytes[14..16]);
        Flags = U32(bytes[16..20]);
        NextCommand = U32(bytes[20..24]);
        MessageId = U64(bytes[24..32]);
        if ((Flags & FlagAsyncCommand) != 0)
            AsyncId = U64(bytes[32..40]);
        else
            TreeId = U32(bytes[36..40]);

        SessionId = U64(bytes[40..48]);
        Signature = new WireId(bytes[48..64]);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortHeader(int length) => throw new WireFormatException($"wire: header needs {HeaderSize} bytes, got {length}");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadProtocolId() => throw new WireFormatException("wire: bad protocol id (not an SMB2 packet)");
    }
}
