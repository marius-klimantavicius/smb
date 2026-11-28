namespace Smb.Client;

internal readonly record struct ClientWriteResponse
{
    public uint Count { get; init; }
    public uint Remaining { get; init; }
    public ushort ChannelInfoOffset { get; init; }
    public ushort ChannelInfoLength { get; init; }

    public ClientWriteResponse(uint count, uint remaining, ushort channelInfoOffset, ushort channelInfoLength)
    {
        Count = count;
        Remaining = remaining;
        ChannelInfoOffset = channelInfoOffset;
        ChannelInfoLength = channelInfoLength;
    }
}