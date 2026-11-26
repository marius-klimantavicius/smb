namespace Smb.Client;

/// <summary>The outcome of matching a name against a shell pattern.</summary>
/// <param name="Matched">Whether the pattern matched the entire name. False on a syntax error.</param>
/// <param name="Error"><see cref="SmbErrors.BadPattern"/> if matching encountered a malformed class,
/// or <see langword="null"/> if matching completed without a syntax error.</param>
public readonly record struct SmbMatchResult(bool Matched, SmbBadPatternException? Error)
{
    internal bool GetMatchOrThrow()
    {
        if (Error is not null)
            throw new SmbBadPatternException();
        return Matched;
    }
}
