using System.Buffers;

namespace Smb.Wire;

public readonly struct TreeDisconnectResponse
{
    public void Append(ArrayBufferWriter<byte> destination) => WireResponses.AppendSimple(destination);
}
