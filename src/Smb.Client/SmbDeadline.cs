namespace Smb.Client;

/// <summary>A shared SMB operation context with an absolute deadline and optional cancellation.</summary>
/// <remarks>Dispose the context after all operations using it have completed.</remarks>
public sealed class SmbDeadline : IDisposable
{
    // The system timer limits a single wait to 0xfffffffe milliseconds.
    private static readonly TimeSpan MaximumTimerDelay = TimeSpan.FromMilliseconds(0xfffffffe);
    private readonly object _gate = new object();
    private readonly CancellationSignal _signal = new CancellationSignal();
    private readonly TimeProvider _clock;
    private readonly TimeSpan _duration;
    private readonly long _started;
    private readonly CancellationTokenRegistration _cancellationRegistration;
    private ITimer? _timer;
    private int _disposed;

    internal OperationCancellation Context
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return _signal.Context;
        }
    }

    public SmbDeadline(DateTimeOffset deadline, CancellationToken cancellationToken = default,
        TimeProvider? timeProvider = null)
    {
        _clock = timeProvider ?? TimeProvider.System;
        _duration = deadline - _clock.GetUtcNow();
        _started = _clock.GetTimestamp();
        try
        {
            _cancellationRegistration = cancellationToken.UnsafeRegister(static state =>
                ((SmbDeadline)state!).Cancel(), this);
            Schedule();
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        _cancellationRegistration.Dispose();
        lock (_gate)
        {
            StopTimer();
            _signal.Dispose();
        }
    }

    private void Schedule()
    {
        lock (_gate)
        {
            if (_disposed != 0 || _signal.Context.Token.IsCancellationRequested)
                return;

            var remaining = _duration - _clock.GetElapsedTime(_started);
            if (remaining <= TimeSpan.Zero)
            {
                StopTimer();
                _cancellationRegistration.Unregister();
                _signal.Cancel(isTimeout: true);
                return;
            }

            if (_timer is null)
            {
                using var flow = ExecutionContext.IsFlowSuppressed() ? default : ExecutionContext.SuppressFlow();
                _timer = _clock.CreateTimer(static state => ((SmbDeadline)state!).Schedule(), this,
                    Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            }
            var ticks = Math.Min(remaining.Ticks, MaximumTimerDelay.Ticks);
            var milliseconds = (ticks - 1) / TimeSpan.TicksPerMillisecond + 1;
            _timer.Change(TimeSpan.FromMilliseconds(milliseconds), Timeout.InfiniteTimeSpan);
        }
    }

    private void Cancel()
    {
        lock (_gate)
        {
            if (_disposed != 0)
                return;

            StopTimer();
            _signal.Cancel(isTimeout: false);
        }
    }

    private void StopTimer()
    {
        _timer?.Dispose();
        _timer = null;
    }
}

internal readonly record struct OperationCancellation
{
    public CancellationToken Token { get; init; }
    public CancellationSignal? Signal { get; init; }

    internal bool IsTimeout => Signal?.IsTimeout == true;

    public OperationCancellation(CancellationToken Token, CancellationSignal? Signal = null)
    {
        this.Token = Token;
        this.Signal = Signal;
    }

    public void Deconstruct(out CancellationToken Token, out CancellationSignal? Signal)
    {
        Token = this.Token;
        Signal = this.Signal;
    }

    public static implicit operator OperationCancellation(CancellationToken token) => new OperationCancellation(token);

    internal SmbContextException CreateException(OperationCanceledException cause)
    {
        if (cause.CancellationToken != Token)
            cause = new OperationCanceledException(cause.Message, cause, Token);
        return new SmbContextException(cause, IsTimeout);
    }
}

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

    private enum Cause { None, Canceled, Deadline }
}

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
            Context = request;
        else if (!request.Token.CanBeCanceled)
            Context = context;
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
