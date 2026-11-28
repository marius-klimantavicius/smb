namespace Smb.Client;

internal sealed class DfsPath
{
    internal string Host { get; }
    internal string TreePath { get; }
    internal string RelativePath { get; }

    private DfsPath(string host, string treePath, string relativePath)
    {
        Host = host;
        TreePath = treePath;
        RelativePath = relativePath;
    }

    internal static DfsPath Parse(string path)
    {
        var start = path.StartsWith(@"\\", StringComparison.Ordinal) ? 2 : 1;
        if (path.Length <= start || path[0] != '\\' || path.IndexOfAny(['/', '\0']) >= 0)
            throw ClientWire.Broken("DFS referral path");

        var separator = path.IndexOf('\\', start);
        if (separator <= start)
            throw ClientWire.Broken("DFS referral path");

        var end = path.IndexOf('\\', separator + 1);
        if (end < 0)
            end = path.Length;

        var host = path[start..separator];
        var share = path[(separator + 1)..end];
        if (share is "" or "." or ".." || Uri.CheckHostName(host) == UriHostNameType.Unknown)
            throw ClientWire.Broken("DFS referral path");

        return new DfsPath(host, @"\\" + path[start..end], path[end..].Trim('\\'));
    }
}