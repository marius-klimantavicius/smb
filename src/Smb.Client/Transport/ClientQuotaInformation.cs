namespace Smb.Client;

internal readonly record struct ClientQuotaInformation
{
    public uint NextEntryOffset { get; init; }
    public uint SidLength { get; init; }
    public ClientFiletime ChangeTime { get; init; }
    public long QuotaUsed { get; init; }
    public long QuotaThreshold { get; init; }
    public long QuotaLimit { get; init; }
    public ClientSid Sid { get; init; }

    public ClientQuotaInformation(uint nextEntryOffset, uint sidLength, ClientFiletime changeTime, long quotaUsed, long quotaThreshold, long quotaLimit, ClientSid sid)
    {
        NextEntryOffset = nextEntryOffset;
        SidLength = sidLength;
        ChangeTime = changeTime;
        QuotaUsed = quotaUsed;
        QuotaThreshold = quotaThreshold;
        QuotaLimit = quotaLimit;
        Sid = sid;
    }
}