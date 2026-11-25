// Copyright 2010 The Go Authors. All rights reserved.
// Portions Copyright 2021 Hiroshi Ioka. All rights reserved.
// See THIRD-PARTY-NOTICES.txt for the license.

using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbShare
{
    /// <summary>Lists share paths matching a shell pattern in lexicographic order.</summary>
    public Task<IReadOnlyList<string>> GlobAsync(string pattern, CancellationToken cancellationToken = default) =>
        GlobAsync("", pattern, cancellationToken);

    internal async Task<IReadOnlyList<string>> GlobAsync(string root, string pattern, CancellationToken cancellationToken)
    {
        pattern = SmbPath.NormalizePattern(pattern);
        _ = SmbPath.Match(pattern, "");

        if (!SmbPath.HasMeta(pattern))
        {
            try
            {
                await LstatAsync(SmbPath.CombineRoot(root, pattern), cancellationToken).ConfigureAwait(false);
                return [pattern];
            }
            catch (SmbPathException error) when (!CausedBy<OperationCanceledException>(error))
            {
                return [];
            }
        }

        (string directory, string filePattern) = SmbPath.Split(pattern);
        directory = directory.Length switch
        {
            0 => root.Length == 0 ? "." : "",
            1 => directory,
            _ => directory[..^1]
        };

        IReadOnlyList<string> directories;
        if (SmbPath.HasMeta(directory))
        {
            if (directory == pattern)
                throw new SmbBadPatternException();
            directories = await GlobAsync(root, directory, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            directories = [directory];
        }

        var matches = new List<string>();
        foreach (string path in directories)
            await GlobDirectoryAsync(root, path, filePattern, matches, cancellationToken).ConfigureAwait(false);
        matches.Sort(SmbNameComparer.Instance);
        return matches;
    }

    private async Task GlobDirectoryAsync(string root, string directory, string pattern, List<string> matches,
        CancellationToken cancellationToken)
    {
        string path = SmbPath.CombineRoot(root, directory);
        SmbFile file;
        try
        {
            SmbFileStat stat = await StatAsync(path, cancellationToken).ConfigureAwait(false);
            if (!stat.IsDirectory)
                return;
            file = await OpenAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (SmbPathException error) when (!CausedBy<OperationCanceledException>(error))
        {
            return;
        }

        var entries = new List<SmbFileStat>();
        try
        {
            string serverPattern = SmbPath.SimplifyPattern(pattern);
            while (true)
                entries.AddRange(await file.QueryDirectoryAsync(serverPattern, cancellationToken).ConfigureAwait(false));
        }
        catch (SmbResponseException error) when (error.Status == StatusNoMoreFiles)
        {
        }
        catch (SmbResponseException error) when (error.Status == StatusNoSuchFile)
        {
            matches.Clear();
            return;
        }
        catch (Exception error) when (IsOperationError(error))
        {
            throw new SmbPathException("readdir", file.Name, error);
        }
        finally
        {
            await file.TryCloseAsync().ConfigureAwait(false);
        }

        foreach (SmbFileStat entry in entries)
        {
            if (SmbPath.Match(pattern, entry.Name))
                matches.Add(directory.Length == 0 ? entry.Name : SmbPath.Join(directory, entry.Name));
        }
    }
}
