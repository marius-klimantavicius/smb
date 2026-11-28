namespace Smb.Wire;

public sealed class NtStatusException : Exception
{
    public uint Status { get; set; }
    public override string Message => $"ntstatus 0x{Status:X8}";

    public NtStatusException(uint status)
    {
        Status = status;
    }

    /// <summary>Creates the zero-valued wire error with status STATUS_SUCCESS.</summary>
    public NtStatusException() : this(0) { }
}