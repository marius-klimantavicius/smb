namespace Smb.Client;

/// <summary>The target and path error from reading a symbolic link.</summary>
public readonly record struct SmbReadLinkResult
{
    /// <summary>The link target on success, or an empty string on failure.</summary>
    public string Target { get; init; }

    /// <summary>The path error, or <see langword="null"/> on success.</summary>
    public SmbPathException? Error { get; init; }

    /// <summary>The target and path error from reading a symbolic link.</summary>
    /// <param name="target">The link target on success, or an empty string on failure.</param>
    /// <param name="error">The path error, or <see langword="null"/> on success.</param>
    public SmbReadLinkResult(string target, SmbPathException? error)
    {
        Target = target;
        Error = error;
    }
}
