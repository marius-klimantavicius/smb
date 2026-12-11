using System.Text;
using System.Text.Unicode;
using Smb.Wire;

namespace Smb.Server.Vfs;

public sealed record FileInfo
{
    private readonly string _name;
    private readonly long? _allocationSize;
    private readonly DateTimeOffset _creationTime;
    private readonly DateTimeOffset _lastAccess;
    private readonly DateTimeOffset _lastWrite;
    private readonly DateTimeOffset _changeTime;

    public long Size { get; init; }
    public long AllocationSize { get => _allocationSize ?? Size; init => _allocationSize = value; }
    public bool IsDir { get; init; }
    public uint Attributes { get; init; }
    internal bool UseStoredAttributes { get; init; }

    public string Name
    {
        get => _name;
        init { _name = value; OriginalNameOctets = null; }
    }

    // Latin-1 stores each input byte in one immutable code unit, preserving record value equality.
    internal string? OriginalNameOctets { get; private init; }

    public DateTimeOffset CreationTime
    {
        get => _creationTime;
        init { _creationTime = value; CreationTimestamp = null; }
    }

    public DateTimeOffset LastAccess
    {
        get => _lastAccess;
        init { _lastAccess = value; LastAccessTimestamp = null; }
    }

    public DateTimeOffset LastWrite
    {
        get => _lastWrite;
        init { _lastWrite = value; LastWriteTimestamp = null; }
    }

    public DateTimeOffset ChangeTime
    {
        get => _changeTime;
        init { _changeTime = value; ChangeTimestamp = null; }
    }

    // Exact timestamps take precedence in SMB responses until the corresponding date property is assigned.
    public FiletimeTimestamp? CreationTimestamp { get; init; }

    public FiletimeTimestamp? LastAccessTimestamp { get; init; }
    public FiletimeTimestamp? LastWriteTimestamp { get; init; }
    public FiletimeTimestamp? ChangeTimestamp { get; init; }

    public FileInfo(string name, long size, bool isDir, uint attributes, DateTimeOffset creationTime, DateTimeOffset lastAccess, DateTimeOffset lastWrite, DateTimeOffset changeTime)
    {
        Size = size;
        IsDir = isDir;
        Attributes = attributes;
        _name = name;
        _creationTime = creationTime;
        _lastAccess = lastAccess;
        _lastWrite = lastWrite;
        _changeTime = changeTime;
    }

    /// <summary>Creates file metadata with an empty name, zero size and unset timestamps.</summary>
    public FileInfo() : this(string.Empty, 0, false, 0, default, default, default, default) { }

    /// <summary>Returns metadata with a byte-valued UTF-8 name, preserving bytes that cannot be decoded.</summary>
    public FileInfo WithUtf8Name(ReadOnlySpan<byte> bytes) =>
        Utf8.IsValid(bytes) ? this with { Name = Encoding.UTF8.GetString(bytes) } : this with { Name = FileSystemInformation.DecodeUtf8Name(bytes), OriginalNameOctets = Encoding.Latin1.GetString(bytes) };

    /// <summary>Returns an independent copy of the name bytes supplied by the backend.</summary>
    public byte[] GetUtf8NameBytes() => OriginalNameOctets is { } original ? Encoding.Latin1.GetBytes(original) : Encoding.UTF8.GetBytes(Name);
}