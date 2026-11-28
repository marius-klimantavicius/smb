using System.Buffers;

namespace Smb.Wire;

public readonly struct LogoffResponse
{
    public void Append(ArrayBufferWriter<byte> destination) => WireResponses.AppendSimple(destination);
}