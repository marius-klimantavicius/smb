namespace Smb.Client;

/// <summary>The outcome of matching a name against a shell pattern.</summary>
public readonly record struct SmbMatchResult
{
    /// <summary>Whether the pattern matched the entire name. False on a syntax error.</summary>
    public bool Matched { get; init; }

    /// <summary><see cref="SmbErrors.BadPattern"/> if matching encountered a malformed class,
    /// or <see langword="null"/> if matching completed without a syntax error.</summary>
    public SmbBadPatternException? Error { get; init; }

    /// <summary>The outcome of matching a name against a shell pattern.</summary>
    /// <param name="matched">Whether the pattern matched the entire name. False on a syntax error.</param>
    /// <param name="error"><see cref="SmbErrors.BadPattern"/> if matching encountered a malformed class,
    /// or <see langword="null"/> if matching completed without a syntax error.</param>
    public SmbMatchResult(bool matched, SmbBadPatternException? error)
    {
        Matched = matched;
        Error = error;
    }

    public void Deconstruct(out bool matched, out SmbBadPatternException? error)
    {
        matched = Matched;
        error = Error;
    }

    internal bool GetMatchOrThrow()
    {
        if (Error is not null)
            throw new SmbBadPatternException();

        return Matched;
    }
}
