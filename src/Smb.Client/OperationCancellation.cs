namespace Smb.Client;

internal readonly record struct OperationCancellation
{
    public CancellationToken Token { get; init; }
    public CancellationSignal? Signal { get; init; }

    internal bool IsTimeout => Signal?.IsTimeout == true;

    public OperationCancellation(CancellationToken token, CancellationSignal? signal = null)
    {
        Token = token;
        Signal = signal;
    }

    public static implicit operator OperationCancellation(CancellationToken token) => new OperationCancellation(token);

    internal SmbContextException CreateException(OperationCanceledException cause)
    {
        if (cause.CancellationToken != Token)
            cause = new OperationCanceledException(cause.Message, cause, Token);

        return new SmbContextException(cause, IsTimeout);
    }
}