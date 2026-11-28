namespace Smb.Client;

/// <summary>A shared SMB operation context with an absolute deadline and optional cancellation.</summary>
/// <remarks>Dispose the context after all operations using it have completed.</remarks>
public sealed class SmbDeadline : IDisposable
{
    // The system timer limits a single wait to 0xfffffffe milliseconds.
    private static readonly TimeSpan MaximumTimerDelay = TimeSpan.FromMilliseconds(0xfffffffe);
    private readonly Lock _gate = new Lock();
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
            lock (_gate)
                return _signal.Context;
        }
    }

    public SmbDeadline(DateTimeOffset deadline, CancellationToken cancellationToken = default, TimeProvider? timeProvider = null)
    {
        _clock = timeProvider ?? TimeProvider.System;
        _duration = deadline - _clock.GetUtcNow();
        _started = _clock.GetTimestamp();

        try
        {
            _cancellationRegistration = cancellationToken.UnsafeRegister(static state => ((SmbDeadline)state!).Cancel(), this);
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
                _timer = _clock.CreateTimer(static state => ((SmbDeadline)state!).Schedule(), this, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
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