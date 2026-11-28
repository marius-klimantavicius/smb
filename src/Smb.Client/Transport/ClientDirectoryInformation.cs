namespace Smb.Client;

internal readonly record struct ClientDirectoryInformation
{
    public uint NextOffset { get; init; }
    public uint FileIndex { get; init; }
    public uint NameLength { get; init; }
    public string Name { get; init; }
    public ClientFileMetadata Metadata { get; init; }

    public ClientDirectoryInformation(uint nextOffset, uint fileIndex, uint nameLength, string name, ClientFileMetadata metadata)
    {
        NextOffset = nextOffset;
        FileIndex = fileIndex;
        NameLength = nameLength;
        Name = name;
        Metadata = metadata;
    }
}