namespace Smb.Server;

/// <summary>Event data supplied to the trace listeners on <see cref="SmbServerOptions.Logger"/>.</summary>
public sealed record SmbServerLogEvent
{
    public string Message { get; init; }
    public string? Address { get; init; }
    public Exception? Error { get; init; }

    public SmbServerLogEvent(string message, string? address = null, Exception? error = null)
    {
        Message = message;
        Address = address;
        Error = error;
    }

    public override string ToString() => (Address, Error) switch
    {
        ({ } address, _) => $"{Message} addr={address}",
        (_, { } error) => $"{Message} err={error.Message}",
        _ => Message,
    };
}
