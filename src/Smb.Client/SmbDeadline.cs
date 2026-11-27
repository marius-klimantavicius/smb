namespace Smb.Client;

/// <summary>A shared SMB operation context with an absolute deadline and optional cancellation.</summary>
/// <remarks>Dispose the context after all operations using it have completed.</remarks>
public sealed class SmbDeadline : IDisposable
{
    // The system timer limits a single wait to 0xfffffffe milliseconds.
    private static readonly TimeSpan MaximumTimerDelay = TimeSpan.FromMilliseconds(0xfffffffe);
    private readonly object gate = new object();
    private readonly CancellationSignal signal = new CancellationSignal();
    private readonly TimeProvider clock;
    private readonly TimeSpan duration;
    private readonly long started;
    private readonly CancellationTokenRegistration cancellationRegistration;
    private ITimer? timer;
    private int disposed;

    public SmbDeadline(DateTimeOffset deadline, CancellationToken cancellationToken = default,
        TimeProvider? timeProvider = null)
    {
        clock = timeProvider ?? TimeProvider.System;
        duration = deadline - clock.GetUtcNow();
        started = clock.GetTimestamp();
        try
        {
            cancellationRegistration = cancellationToken.UnsafeRegister(static state =>
                ((SmbDeadline)state!).Cancel(), this);
            Schedule();
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal OperationCancellation Context
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            return signal.Context;
        }
    }

    private void Schedule()
    {
        lock (gate)
        {
            if (disposed != 0 || signal.Context.Token.IsCancellationRequested)
                return;

            var remaining = duration - clock.GetElapsedTime(started);
            if (remaining <= TimeSpan.Zero)
            {
                StopTimer();
                cancellationRegistration.Unregister();
                signal.Cancel(isTimeout: true);
                return;
            }

            if (timer is null)
            {
                using var flow = ExecutionContext.IsFlowSuppressed() ? default : ExecutionContext.SuppressFlow();
                timer = clock.CreateTimer(static state => ((SmbDeadline)state!).Schedule(), this,
                    Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            }
            var ticks = Math.Min(remaining.Ticks, MaximumTimerDelay.Ticks);
            var milliseconds = (ticks - 1) / TimeSpan.TicksPerMillisecond + 1;
            timer.Change(TimeSpan.FromMilliseconds(milliseconds), Timeout.InfiniteTimeSpan);
        }
    }

    private void Cancel()
    {
        lock (gate)
        {
            if (disposed != 0)
                return;

            StopTimer();
            signal.Cancel(isTimeout: false);
        }
    }

    private void StopTimer()
    {
        timer?.Dispose();
        timer = null;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;

        cancellationRegistration.Dispose();
        lock (gate)
        {
            StopTimer();
            signal.Dispose();
        }
    }
}

internal readonly record struct OperationCancellation(CancellationToken Token, CancellationSignal? Signal = null)
{
    internal bool IsTimeout => Signal?.IsTimeout == true;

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
    private enum Cause { None, Canceled, Deadline }

    private readonly CancellationTokenSource source = new CancellationTokenSource();
    private int cause;

    internal OperationCancellation Context => new OperationCancellation(source.Token, this);
    internal bool IsTimeout => Volatile.Read(ref cause) == (int)Cause.Deadline;

    internal CancellationTokenRegistration Link(OperationCancellation parent) =>
        parent.Token.UnsafeRegister(static state =>
        {
            var (signal, input) = ((CancellationSignal, OperationCancellation))state!;
            signal.Cancel(input.IsTimeout);
        }, (this, parent));

    internal void Cancel(bool isTimeout)
    {
        var reason = (int)(isTimeout ? Cause.Deadline : Cause.Canceled);
        if (Interlocked.CompareExchange(ref cause, reason, (int)Cause.None) == (int)Cause.None)
            source.Cancel();
    }

    public void Dispose() => source.Dispose();
}

internal readonly struct CancellationScope : IDisposable
{
    private readonly CancellationTokenSource? linked;
    private readonly CancellationSignal? signal;
    private readonly CancellationTokenRegistration contextRegistration;
    private readonly CancellationTokenRegistration requestRegistration;

    internal CancellationScope(OperationCancellation context, OperationCancellation request)
    {
        if (!context.Token.CanBeCanceled || request.Token == context.Token)
            Context = request;
        else if (!request.Token.CanBeCanceled)
            Context = context;
        else if (context.Signal is null && request.Signal is null)
        {
            linked = CancellationTokenSource.CreateLinkedTokenSource(context.Token, request.Token);
            Context = linked.Token;
        }
        else
        {
            var combined = new CancellationSignal();
            signal = combined;
            Context = combined.Context;
            contextRegistration = combined.Link(context);
            requestRegistration = combined.Link(request);
        }
    }

    internal OperationCancellation Context { get; }
    internal CancellationToken Token => Context.Token;

    public void Dispose()
    {
        contextRegistration.Dispose();
        requestRegistration.Dispose();
        signal?.Dispose();
        linked?.Dispose();
    }
}
