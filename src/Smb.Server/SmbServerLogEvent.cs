namespace Smb.Server;

/// <summary>Event data supplied to the trace listeners on <see cref="SmbServerOptions.Logger"/>.</summary>
public sealed record SmbServerLogEvent
{
    public string Message { get; init; }
    public string? Address { get; init; }
    public Exception? Error { get; init; }

    public SmbServerLogEvent(string Message, string? Address = null, Exception? Error = null)
    {
        this.Message = Message;
        this.Address = Address;
        this.Error = Error;
    }

    public void Deconstruct(out string Message, out string? Address, out Exception? Error)
    {
        Message = this.Message;
        Address = this.Address;
        Error = this.Error;
    }

    public override string ToString() => (Address, Error) switch
    {
        ({ } address, _) => $"{Message} addr={address}",
        (_, { } error) => $"{Message} err={error.Message}",
        _ => Message
    };
}
