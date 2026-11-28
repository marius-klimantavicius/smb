namespace Smb.Client;

internal sealed class CancellationSignal : IDisposable
{
    private readonly CancellationTokenSource _source = new CancellationTokenSource();
    private int _cause;

    internal OperationCancellation Context => new OperationCancellation(_source.Token, this);
    internal bool IsTimeout => Volatile.Read(ref _cause) == (int)Cause.Deadline;

    public void Dispose() => _source.Dispose();

    internal CancellationTokenRegistration Link(OperationCancellation parent) =>
        parent.Token.UnsafeRegister(static state =>
        {
            var (signal, input) = ((CancellationSignal, OperationCancellation))state!;
            signal.Cancel(input.IsTimeout);
        }, (this, parent));

    internal void Cancel(bool isTimeout)
    {
        var reason = (int)(isTimeout ? Cause.Deadline : Cause.Canceled);
        if (Interlocked.CompareExchange(ref _cause, reason, (int)Cause.None) == (int)Cause.None)
            _source.Cancel();
    }

    private enum Cause
    {
        None,
        Canceled,
        Deadline,
    }
}