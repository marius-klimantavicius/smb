namespace Smb.Server;

/// <summary>Event data supplied to the trace listeners on <see cref="SmbServerOptions.Logger"/>.</summary>
public sealed record SmbServerLogEvent(string Message, string? Address = null, Exception? Error = null)
{
    public override string ToString() => (Address, Error) switch
    {
        ({ } address, _) => $"{Message} addr={address}",
        (_, { } error) => $"{Message} err={error.Message}",
        _ => Message
    };
}
