namespace Smb.Client;

internal sealed class DfsReferral
{
    internal string Prefix { get; }
    internal IReadOnlyList<DfsPath> Targets { get; }
    internal bool IsInterlink { get; }
    internal long ExpiresAt { get; }

    internal DfsReferral(string prefix, IReadOnlyList<DfsPath> targets, bool isInterlink, long expiresAt)
    {
        Prefix = prefix;
        Targets = targets;
        IsInterlink = isInterlink;
        ExpiresAt = expiresAt;
    }
}