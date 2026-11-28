namespace Smb.Client;

/// <summary>The shell pattern contains an invalid character class.</summary>
public sealed class SmbBadPatternException : ArgumentException
{
    public SmbBadPatternException() : base("syntax error in pattern") { }
}