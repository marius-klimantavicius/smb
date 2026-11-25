namespace Smb.Transport;

/// <summary>
/// A server Direct-TCP write exceeded <see cref="DirectTcpConnection.ServerMaximumMessageLength"/>.
/// The inherited <see cref="ArgumentOutOfRangeException.ActualValue"/> holds the payload length in bytes as a <see cref="long"/>.
/// </summary>
/// <remarks>Corresponds to the Go server transport's <c>ErrFrameTooLarge</c> error.</remarks>
public sealed class FrameTooLargeException : ArgumentOutOfRangeException
{
    internal FrameTooLargeException(string paramName, long payloadLength)
        : base(paramName, payloadLength, $"transport: frame exceeds maximum length: {payloadLength} bytes")
    {
    }
}
