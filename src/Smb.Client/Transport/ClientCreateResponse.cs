using Smb.Wire;

namespace Smb.Client;

internal readonly record struct ClientCreateResponse
{
    public byte OplockLevel { get; init; }
    public byte Flags { get; init; }
    public uint CreateAction { get; init; }
    public ClientFileMetadata Metadata { get; init; }
    public WireId FileId { get; init; }
    public uint CreateContextsOffset { get; init; }
    public uint CreateContextsLength { get; init; }
    public ReadOnlyMemory<byte> Contexts { get; init; }

    public ClientCreateResponse(byte oplockLevel, byte flags, uint createAction, ClientFileMetadata metadata, WireId fileId, uint createContextsOffset, uint createContextsLength, ReadOnlyMemory<byte> contexts)
    {
        OplockLevel = oplockLevel;
        Flags = flags;
        CreateAction = createAction;
        Metadata = metadata;
        FileId = fileId;
        CreateContextsOffset = createContextsOffset;
        CreateContextsLength = createContextsLength;
        Contexts = contexts;
    }
}