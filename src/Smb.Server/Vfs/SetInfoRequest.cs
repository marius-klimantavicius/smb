using Smb.Wire;

namespace Smb.Server.Vfs;

public sealed record SetInfoRequest
{
    public DateTimeOffset? CreationTime
    {
        get => CreationTimestamp is { } time ? AsDateTimeOffset(time) : field;
        init { field = value; CreationTimestamp = null; }
    }

    public DateTimeOffset? LastAccessTime
    {
        get => LastAccessTimestamp is { } time ? AsDateTimeOffset(time) : field;
        init { field = value; LastAccessTimestamp = null; }
    }

    public DateTimeOffset? LastWriteTime
    {
        get => LastWriteTimestamp is { } time ? AsDateTimeOffset(time) : field;
        init { field = value; LastWriteTimestamp = null; }
    }

    public DateTimeOffset? ChangeTime
    {
        get => ChangeTimestamp is { } time ? AsDateTimeOffset(time) : field;
        init { field = value; ChangeTimestamp = null; }
    }

    // SMB supplies the exact timestamp for each nonzero FILETIME. The corresponding
    // DateTimeOffset property is null if that timestamp is outside its range.
    public FiletimeTimestamp? CreationTimestamp { get; init; }

    public FiletimeTimestamp? LastAccessTimestamp { get; init; }
    public FiletimeTimestamp? LastWriteTimestamp { get; init; }
    public FiletimeTimestamp? ChangeTimestamp { get; init; }
    public uint? Attributes { get; init; }
    public long? EndOfFile { get; init; }

    private static DateTimeOffset? AsDateTimeOffset(FiletimeTimestamp timestamp) => timestamp.TryToDateTimeOffset(out var time) ? time : null;
}