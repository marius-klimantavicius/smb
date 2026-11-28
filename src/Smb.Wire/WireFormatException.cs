namespace Smb.Wire;

public sealed class WireFormatException : FormatException
{
    public WireFormatException(string message) : base(message) { }
}