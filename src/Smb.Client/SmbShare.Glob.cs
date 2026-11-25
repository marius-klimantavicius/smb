// Copyright 2010 The Go Authors. All rights reserved.
// Portions Copyright 2021 Hiroshi Ioka. All rights reserved.
// See THIRD-PARTY-NOTICES.txt for the license.

using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbShare
{
    /// <summary>Lists share paths matching a shell pattern in lexicographic order.</summary>
    public Task<IReadOnlyList<string>> GlobAsync(string pattern, CancellationToken cancellationToken = default) =>
        GlobAsync("", pattern, rootHasMeta: false, cancellationToken);

    internal Task<IReadOnlyList<string>> GlobRootedAsync(string root, string pattern, CancellationToken cancellationToken) =>
        GlobAsync(root, pattern, SmbPath.HasMeta(root), cancellationToken);

    private async Task<IReadOnlyList<string>> GlobAsync(string root, string pattern, bool rootHasMeta,
        CancellationToken cancellationToken)
    {
        using var scope = new CancellationScope(context, cancellationToken);
        return await GlobCoreAsync(root, pattern, rootHasMeta, scope.Context).ConfigureAwait(false);
    }

    private async Task<IReadOnlyList<string>> GlobCoreAsync(string root, string pattern, bool rootHasMeta,
        OperationCancellation cancellation)
    {
        pattern = SmbPath.NormalizePattern(pattern);
        if (rootHasMeta)
            _ = SmbPath.Match(root + SmbPath.PathSeparator + pattern, "");
        // A literal root makes the first chunk fail before Go reaches a leading star in the suffix.
        else if (root.Length == 0 || !pattern.StartsWith('*'))
            _ = SmbPath.Match(pattern, "");

        if (!rootHasMeta && !SmbPath.HasMeta(pattern))
        {
            if (root.Length != 0 && EscapesGlobRoot(pattern))
                return [];
            string path = root.Length == 0 ? pattern : root + SmbPath.PathSeparator + pattern;
            try
            {
                await StatCoreAsync(path, false, cancellation).ConfigureAwait(false);
                return [pattern];
            }
            catch (SmbPathException)
            {
                return [];
            }
        }

        (string directory, string filePattern) = SmbPath.Split(pattern);
        IReadOnlyList<string> directories;
        if (rootHasMeta && directory.Length == 0)
        {
            if (!MatchesGlobRoot(root, out SmbBadPatternException? entryError))
            {
                // Errors from matching an entry are visible only if there is a candidate to match.
                if (entryError is not null && await GlobRootExistsAsync(root, cancellation).ConfigureAwait(false))
                    throw entryError;
                return [];
            }
            directories = [""];
        }
        else
        {
            directory = directory.Length switch
            {
                0 => root.Length == 0 ? "." : "",
                1 when !rootHasMeta => directory,
                _ => directory[..^1]
            };

            if (rootHasMeta || SmbPath.HasMeta(directory))
            {
                if (directory == pattern)
                    throw new SmbBadPatternException();
                directories = await GlobCoreAsync(root, directory, rootHasMeta, cancellation).ConfigureAwait(false);
            }
            else
            {
                directories = [directory];
            }
        }

        var matches = new List<string>();
        foreach (string path in directories)
            await GlobDirectoryAsync(root, path, filePattern, matches, cancellation).ConfigureAwait(false);
        matches.Sort(SmbNameComparer.Instance);
        return matches;
    }

    private static bool MatchesGlobRoot(string root, out SmbBadPatternException? entryError)
    {
        // Validate each prefix as Go's recursion does, then admit only the configured component.
        entryError = null;
        _ = SmbPath.Match(root, "");
        (string directory, string component) = SmbPath.Split(root);
        if (directory.Length > 1)
            directory = directory[..^1];
        if (SmbPath.HasMeta(directory) && !MatchesGlobRoot(directory, out entryError))
            return false;
        if (component is "" or "." or "..")
            return false;

        try
        {
            return SmbPath.Match(component, component);
        }
        catch (SmbBadPatternException error)
        {
            entryError = error;
            return false;
        }
    }

    private async Task<bool> GlobRootExistsAsync(string root, OperationCancellation cancellation)
    {
        try
        {
            await StatCoreAsync(root, false, cancellation).ConfigureAwait(false);
            return true;
        }
        catch (SmbPathException)
        {
            return false;
        }
    }

    private async Task GlobDirectoryAsync(string root, string directory, string pattern, List<string> matches,
        OperationCancellation cancellation)
    {
        if (root.Length != 0 && EscapesGlobRoot(directory))
            return;
        string path = SmbPath.CombineRoot(root, directory);
        SmbFile file;
        try
        {
            SmbFileStat stat = await StatCoreAsync(path, true, cancellation).ConfigureAwait(false);
            if (!stat.IsDirectory)
                return;
            file = await OpenFileCoreAsync(path, SmbOpenFlags.ReadOnly, 0, cancellation).ConfigureAwait(false);
        }
        catch (SmbPathException)
        {
            return;
        }

        var entries = new List<SmbFileStat>();
        try
        {
            string serverPattern = SmbPath.SimplifyPattern(pattern);
            while (true)
                entries.AddRange(await file.QueryDirectoryAsync(serverPattern, cancellation).ConfigureAwait(false));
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
            if (root.Length != 0 && entry.Name.AsSpan().ContainsAny('/', SmbPath.PathSeparator))
                continue;
            if (SmbPath.Match(pattern, entry.Name))
                matches.Add(directory.Length == 0 ? entry.Name : SmbPath.Join(directory, entry.Name));
        }
    }

    private static bool EscapesGlobRoot(string path)
    {
        if (!path.Contains("..", StringComparison.Ordinal))
            return false;

        int depth = 0;
        ReadOnlySpan<char> relative = path;
        foreach (Range range in relative.Split(SmbPath.PathSeparator))
        {
            ReadOnlySpan<char> component = relative[range];
            if (component.SequenceEqual(".."))
            {
                if (--depth < 0)
                    return true;
            }
            else if (!component.IsEmpty && !component.SequenceEqual("."))
            {
                depth++;
            }
        }
        return false;
    }
}
