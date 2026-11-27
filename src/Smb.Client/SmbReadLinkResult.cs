namespace Smb.Client;

/// <summary>The target and path error from reading a symbolic link.</summary>
public readonly record struct SmbReadLinkResult
{
    /// <summary>The link target on success, or an empty string on failure.</summary>
    public string Target { get; init; }

    /// <summary>The path error, or <see langword="null"/> on success.</summary>
    public SmbPathException? Error { get; init; }

    /// <summary>The target and path error from reading a symbolic link.</summary>
    /// <param name="Target">The link target on success, or an empty string on failure.</param>
    /// <param name="Error">The path error, or <see langword="null"/> on success.</param>
    public SmbReadLinkResult(string Target, SmbPathException? Error)
    {
        this.Target = Target;
        this.Error = Error;
    }

    public void Deconstruct(out string Target, out SmbPathException? Error)
    {
        Target = this.Target;
        Error = this.Error;
    }
}
