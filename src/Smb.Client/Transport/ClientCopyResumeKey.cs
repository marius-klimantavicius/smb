namespace Smb.Client;

internal readonly record struct ClientCopyResumeKey
{
    public ReadOnlyMemory<byte> Key { get; init; }
    public ReadOnlyMemory<byte> Context { get; init; }

    public ClientCopyResumeKey(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> context)
    {
        Key = key;
        Context = context;
    }
}