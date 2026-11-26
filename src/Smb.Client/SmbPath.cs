using System.Text.RegularExpressions;

namespace Smb.Client;

/// <summary>Path rules for SMB shares, independent of the local operating system.</summary>
public static partial class SmbPath
{
    public const char PathSeparator = '\\';

    /// <summary>Controls automatic substitution of forward slashes and leading current-directory segments.</summary>
    public static bool NormalizePaths { get; set; } = true;

    public static bool IsPathSeparator(char character) => character == PathSeparator;

    /// <summary>Tests a single byte of an SMB path for the backslash separator.</summary>
    public static bool IsPathSeparatorByte(byte value) => value == PathSeparator;

    internal static string Base(string path)
    {
        ReadOnlySpan<char> trimmed = path.AsSpan().TrimEnd(PathSeparator);
        return trimmed[(trimmed.LastIndexOf(PathSeparator) + 1)..].ToString();
    }

    internal static string Dir(string path)
    {
        if (path.Length == 0)
            return path;

        ReadOnlySpan<char> trimmed = path.AsSpan().TrimEnd(PathSeparator);
        if (trimmed.IsEmpty)
            return "\\";

        int index = trimmed.LastIndexOf(PathSeparator);
        if (index < 0)
            return "";

        ReadOnlySpan<char> prefix = trimmed[..index].TrimEnd(PathSeparator);
        return prefix.IsEmpty ? "\\" : prefix.ToString();
    }

    internal static void Validate(string operation, string path, bool allowAbsolute = false)
    {
        if (!NormalizePaths && path.Contains('/'))
            throw new SmbPathException(operation, path,
                new ArgumentException(@"can't use '/' as a path separator; use '\' instead"));
        if (!allowAbsolute && path.StartsWith(PathSeparator))
            throw new SmbPathException(operation, path,
                new ArgumentException(@"leading '\' is not allowed in this operation"));
    }

    internal static void ValidateMount(string path)
    {
        if (!MountPathPattern().IsMatch(path))
            throw new SmbPathException("mount", path,
                new ArgumentException(@"mount path must be a valid share name (\\<server>\<share>)"));
    }

    internal static string Normalize(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!NormalizePaths)
            return path;
        path = NormalizePattern(path);
        return path == "." ? "" : path;
    }

    internal static string NormalizePattern(string pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        if (!NormalizePaths)
            return pattern;
        return pattern[CurrentDirectoryPrefixLength(pattern)..].Replace('/', PathSeparator);
    }

    private static int CurrentDirectoryPrefixLength(ReadOnlySpan<char> path)
    {
        int offset = 0;
        while (path.Length - offset >= 2 && path[offset] == '.' && path[offset + 1] is '/' or PathSeparator)
            offset += 2;
        return offset;
    }

    internal static string Join(params string[] elements) => Normalize(string.Join(PathSeparator, elements));

    internal static string CombineRoot(string root, string path)
    {
        if (root.Length == 0)
            return path;
        return path.Length == 0 ? root : root + PathSeparator + path;
    }

    internal static (string Directory, string File) Split(string path)
    {
        int separator = path.LastIndexOf(PathSeparator) + 1;
        return (path[..separator], path[separator..]);
    }

    [GeneratedRegex(@"\A\\\\[^\\/]+\\[^\\/]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex MountPathPattern();
}
