namespace Smb.Client;

internal readonly record struct ClientCloseResponse
{
    public ushort Flags { get; init; }
    public ClientFileMetadata Metadata { get; init; }

    public ClientCloseResponse(ushort flags, ClientFileMetadata metadata)
    {
        Flags = flags;
        Metadata = metadata;
    }
}