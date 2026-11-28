namespace Smb.Client;

internal readonly record struct ClientTreeConnectResponse
{
    public byte ShareType { get; init; }
    public uint ShareFlags { get; init; }
    public uint Capabilities { get; init; }
    public uint MaximalAccess { get; init; }

    public ClientTreeConnectResponse(byte shareType, uint shareFlags, uint capabilities, uint maximalAccess)
    {
        ShareType = shareType;
        ShareFlags = shareFlags;
        Capabilities = capabilities;
        MaximalAccess = maximalAccess;
    }
}