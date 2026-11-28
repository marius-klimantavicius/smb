namespace Smb.Server.Vfs;

internal static class BackendErrors
{
    internal static bool TryGetIoResult(Exception error, out int count, out Exception cause)
    {
        var reported = FindCause<HandleIoException>(error);
        count = reported?.BytesTransferred ?? 0;
        cause = error is HandleIoException direct ? direct.InnerException! : error;
        return error is not OperationCanceledException && (reported is not null || error is IOException or UnauthorizedAccessException or ObjectDisposedException or ArgumentOutOfRangeException);
    }

    internal static T? FindCause<T>(Exception? error, Func<T, bool>? matches = null)
        where T : Exception
    {
        while (error is not null)
        {
            if (error is T cause && (matches is null || matches(cause)))
                return cause;

            if (error is AggregateException group)
            {
                foreach (var inner in group.InnerExceptions)
                {
                    if (FindCause(inner, matches) is { } found)
                        return found;
                }

                return null;
            }

            error = error.InnerException;
        }

        return null;
    }
}
