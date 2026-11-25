namespace Smb.Transport;

/// <summary>The Direct-TCP input ended cleanly between frames.</summary>
public sealed class DirectTcpEndOfStreamException : EndOfStreamException
{
    internal DirectTcpEndOfStreamException(string message) : base(message)
    {
    }
}
