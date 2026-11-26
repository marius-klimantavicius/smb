// Copyright 2010 The Go Authors. All rights reserved.
// Portions Copyright 2021 Hiroshi Ioka. All rights reserved.
// See THIRD-PARTY-NOTICES.txt for the license.

using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbShare
{
    /// <summary>Lists share paths matching a shell pattern in lexicographic order.</summary>
    public Task<IReadOnlyList<string>> GlobAsync(string pattern, CancellationToken cancellationToken = default) =>
        GlobRootedAsync("", pattern, cancellationToken);

    /// <summary>Lists matching share paths and preserves a nil result from the Go glob algorithm as null.</summary>
    /// <remarks>A missing literal or a search that accumulates no matches can return null. A directory query
    /// that reports STATUS_NO_SUCH_FILE replaces accumulated matches with an empty list.</remarks>
    public Task<IReadOnlyList<string>?> GlobOrNullAsync(string pattern, CancellationToken cancellationToken = default) =>
        GlobRootedOrNullAsync("", pattern, cancellationToken);

    internal async Task<IReadOnlyList<string>> GlobRootedAsync(string root, string pattern,
        CancellationToken cancellationToken) =>
        await GlobRootedOrNullAsync(root, pattern, cancellationToken).ConfigureAwait(false) ?? [];

    internal async Task<IReadOnlyList<string>?> GlobRootedOrNullAsync(string root, string pattern,
        CancellationToken cancellationToken)
    {
        using var scope = new CancellationScope(context, cancellationToken);
        pattern = SmbPath.NormalizePattern(pattern);
        string sharePattern = root.Length == 0 ? pattern : root + SmbPath.PathSeparator + pattern;
        IReadOnlyList<string>? matches = await GlobCoreAsync(root, sharePattern, scope.Context)
            .ConfigureAwait(false);
        if (matches is null || root.Length == 0)
            return matches;
        return matches.Select(match => match[(root.Length + 1)..]).ToArray();
    }

    private async Task<IReadOnlyList<string>?> GlobCoreAsync(string root, string pattern,
        OperationCancellation cancellation)
    {
        if (root.Length != 0 && pattern == root)
        {
            // Only the configured root may take part in expansion.
            if (MatchesGlobRoot(root, out SmbBadPatternException? entryError))
                return [root];
            if (entryError is not null && await GlobRootExistsAsync(root, cancellation).ConfigureAwait(false))
                throw entryError;
            return null;
        }

        _ = SmbPath.Match(pattern, "");
        if (!SmbPath.HasMeta(pattern))
        {
            if (IsOutsideGlobRoot(root, pattern))
                return null;
            try
            {
                await StatCoreAsync(pattern, false, cancellation).ConfigureAwait(false);
                return [pattern];
            }
            catch (SmbPathException)
            {
                return null;
            }
        }

        (string directory, string filePattern) = SmbPath.Split(pattern);
        directory = directory.Length switch
        {
            0 => ".",
            1 => directory,
            _ => directory[..^1]
        };

        IReadOnlyList<string>? directories;
        if (SmbPath.HasMeta(directory))
        {
            if (directory == pattern)
                throw new SmbBadPatternException();
            directories = await GlobCoreAsync(root, directory, cancellation).ConfigureAwait(false);
        }
        else
        {
            directories = [directory];
        }

        if (directories is null)
            return null;

        List<string>? matches = null;
        foreach (string path in directories)
            matches = await GlobDirectoryAsync(root, path, filePattern, matches, cancellation).ConfigureAwait(false);
        matches?.Sort(SmbNameComparer.Instance);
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

    private async Task<List<string>?> GlobDirectoryAsync(string root, string directory, string pattern, List<string>? matches,
        OperationCancellation cancellation)
    {
        if (IsOutsideGlobRoot(root, directory))
            return matches;
        SmbFile file;
        try
        {
            SmbFileStat stat = await StatCoreAsync(directory, true, cancellation).ConfigureAwait(false);
            if (!stat.IsDirectory)
                return matches;
            file = await OpenFileCoreAsync(directory, SmbOpenFlags.ReadOnly, 0, cancellation).ConfigureAwait(false);
        }
        catch (SmbPathException)
        {
            return matches;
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
            return [];
        }
        catch (Exception error) when (IsOperationError(error))
        {
            throw new SmbPathException("readdir", file.Name, error);
        }
        finally
        {
            await file.TryCloseAsync(context).ConfigureAwait(false);
        }

        foreach (SmbFileStat entry in entries)
        {
            if (root.Length != 0 && entry.Name.AsSpan().ContainsAny('/', SmbPath.PathSeparator))
                continue;
            if (SmbPath.Match(pattern, entry.Name))
                (matches ??= []).Add(root.Length == 0 ? SmbPath.Join(directory, entry.Name) :
                    directory + SmbPath.PathSeparator + entry.Name);
        }
        return matches;
    }

    private static bool IsOutsideGlobRoot(string root, string path)
    {
        if (root.Length == 0 || path == root)
            return false;
        if (!path.StartsWith(root, StringComparison.Ordinal) || path.Length <= root.Length ||
            path[root.Length] != SmbPath.PathSeparator)
            return true;
        ReadOnlySpan<char> relative = path.AsSpan(root.Length + 1);
        if (!relative.Contains("..", StringComparison.Ordinal))
            return false;

        int depth = 0;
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
