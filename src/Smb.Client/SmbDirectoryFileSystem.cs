namespace Smb.Client;

/// <summary>Read-only filesystem operations rooted at a directory in an SMB share.</summary>
public sealed class SmbDirectoryFileSystem
{
    private readonly SmbShare share;
    private readonly string root;

    internal SmbDirectoryFileSystem(SmbShare share, string root)
    {
        this.share = share;
        this.root = root;
    }

    public Task<SmbFile> OpenAsync(string name, CancellationToken cancellationToken = default) =>
        share.OpenAsync(ToSharePath(name), cancellationToken);

    public Task<SmbFileStat> StatAsync(string name, CancellationToken cancellationToken = default) =>
        share.StatAsync(ToSharePath(name), cancellationToken);

    public Task<byte[]> ReadFileAsync(string name, CancellationToken cancellationToken = default) =>
        share.ReadFileAsync(ToSharePath(name), cancellationToken);

    public Task<IReadOnlyList<SmbFileStat>> ReadDirectoryAsync(string name, CancellationToken cancellationToken = default) =>
        share.ReadDirectoryAsync(ToSharePath(name), cancellationToken);

    public async Task<IReadOnlyList<string>> GlobAsync(string pattern, CancellationToken cancellationToken = default)
    {
        pattern = SmbPath.NormalizePattern(pattern);
        if (root.Length == 0)
            return await share.GlobAsync(pattern, cancellationToken).ConfigureAwait(false);

        IReadOnlyList<string> matches = await share.GlobAsync(root + "\\" + pattern, cancellationToken).ConfigureAwait(false);
        return matches.Select(match => match[(root.Length + 1)..]).ToArray();
    }

    private string ToSharePath(string name)
    {
        name = SmbPath.Normalize(name);
        if (root.Length == 0)
            return name;
        return name.Length == 0 ? root : root + "\\" + name;
    }
}
