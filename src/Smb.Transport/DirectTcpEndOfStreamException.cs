namespace Smb.Transport;

/// <summary>A required Direct-TCP read encountered EOF before the first byte of a frame header or body.</summary>
public sealed class DirectTcpEndOfStreamException : EndOfStreamException
{
    internal DirectTcpEndOfStreamException(string message) : base(message)
    {
    }
}
