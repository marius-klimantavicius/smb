using Smb.Wire;

namespace Smb.Client;

internal readonly record struct ClientIoctlResponse
{
    public uint ControlCode { get; init; }
    public WireId FileId { get; init; }
    public uint InputOffset { get; init; }
    public uint InputCount { get; init; }
    public uint OutputOffset { get; init; }
    public uint OutputCount { get; init; }
    public uint Flags { get; init; }
    public ReadOnlyMemory<byte> Input { get; init; }
    public ReadOnlyMemory<byte> Output { get; init; }

    public ClientIoctlResponse(uint controlCode, WireId fileId, uint inputOffset, uint inputCount, uint outputOffset, uint outputCount, uint flags, ReadOnlyMemory<byte> input, ReadOnlyMemory<byte> output)
    {
        ControlCode = controlCode;
        FileId = fileId;
        InputOffset = inputOffset;
        InputCount = inputCount;
        OutputOffset = outputOffset;
        OutputCount = outputCount;
        Flags = flags;
        Input = input;
        Output = output;
    }
}