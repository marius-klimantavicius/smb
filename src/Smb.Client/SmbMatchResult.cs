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
    /// <param name="Matched">Whether the pattern matched the entire name. False on a syntax error.</param>
    /// <param name="Error"><see cref="SmbErrors.BadPattern"/> if matching encountered a malformed class,
    /// or <see langword="null"/> if matching completed without a syntax error.</param>
    public SmbMatchResult(bool Matched, SmbBadPatternException? Error)
    {
        this.Matched = Matched;
        this.Error = Error;
    }

    public void Deconstruct(out bool Matched, out SmbBadPatternException? Error)
    {
        Matched = this.Matched;
        Error = this.Error;
    }

    internal bool GetMatchOrThrow()
    {
        if (Error is not null)
            throw new SmbBadPatternException();
        return Matched;
    }
}
