namespace Smb.Client;

internal readonly struct CancellationScope : IDisposable
{
    private readonly CancellationTokenSource? _linked;
    private readonly CancellationSignal? _signal;
    private readonly CancellationTokenRegistration _contextRegistration;
    private readonly CancellationTokenRegistration _requestRegistration;

    internal OperationCancellation Context { get; }
    internal CancellationToken Token => Context.Token;

    internal CancellationScope(OperationCancellation context, OperationCancellation request)
    {
        if (!context.Token.CanBeCanceled || request.Token == context.Token)
        {
            Context = request;
        }
        else if (!request.Token.CanBeCanceled)
        {
            Context = context;
        }
        else if (context.Signal is null && request.Signal is null)
        {
            _linked = CancellationTokenSource.CreateLinkedTokenSource(context.Token, request.Token);
            Context = _linked.Token;
        }
        else
        {
            var combined = new CancellationSignal();
            _signal = combined;
            Context = combined.Context;
            _contextRegistration = combined.Link(context);
            _requestRegistration = combined.Link(request);
        }
    }

    public void Dispose()
    {
        _contextRegistration.Dispose();
        _requestRegistration.Dispose();
        _signal?.Dispose();
        _linked?.Dispose();
    }
}