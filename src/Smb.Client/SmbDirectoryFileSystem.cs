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
        OpenDirectoryEntryAsync(share.OpenAsync(ToSharePath(name), cancellationToken));

    public Task<SmbFileStat> StatAsync(string name, CancellationToken cancellationToken = default) =>
        share.StatAsync(ToSharePath(name), cancellationToken);

    /// <inheritdoc cref="SmbShare.ReadFileAsync" />
    public Task<byte[]> ReadFileAsync(string name, CancellationToken cancellationToken = default) =>
        share.ReadFileAsync(ToSharePath(name), cancellationToken);

    /// <inheritdoc cref="SmbShare.ReadFileWithResultAsync" />
    public Task<SmbReadFileResult> ReadFileWithResultAsync(string name, CancellationToken cancellationToken = default) =>
        share.ReadFileWithResultAsync(ToSharePath(name), cancellationToken);

    public Task<IReadOnlyList<SmbFileStat>> ReadDirectoryAsync(string name, CancellationToken cancellationToken = default) =>
        share.ReadDirectoryAsync(ToSharePath(name), cancellationToken);

    public Task<IReadOnlyList<string>> GlobAsync(string pattern, CancellationToken cancellationToken = default) =>
        share.GlobRootedAsync(root, pattern, cancellationToken);

    /// <summary>Lists matches relative to this directory and preserves Go's nil glob result as null.</summary>
    /// <remarks>See <see cref="SmbShare.GlobOrNullAsync"/> for when an empty list is returned.</remarks>
    public Task<IReadOnlyList<string>?> GlobOrNullAsync(string pattern, CancellationToken cancellationToken = default) =>
        share.GlobRootedOrNullAsync(root, pattern, cancellationToken);

    private static async Task<SmbFile> OpenDirectoryEntryAsync(Task<SmbFile> opening)
    {
        SmbFile file = await opening.ConfigureAwait(false);
        file.OpenedThroughDirectoryAdapter = true;
        return file;
    }

    private string ToSharePath(string name) => SmbPath.CombineRoot(root, SmbPath.Normalize(name));
}
