using System.Collections.Concurrent;

namespace Smb.Authentication;

public sealed class MemoryCredentials : ICredentialLookup
{
    private readonly ConcurrentDictionary<(string Domain, string User), byte[]> _keys = new ConcurrentDictionary<(string Domain, string User), byte[]>();

    public void Add(string domain, string user, string password)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(password);
        _keys[(domain, user)] = NtlmServer.ComputeResponseKey(password, user, domain);
    }

    public void AddKey(string domain, string user, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(user);
        if (key.Length != 16)
            throw new ArgumentException("An NTLMv2 response key must contain 16 bytes.", nameof(key));
        _keys[(domain, user)] = key.ToArray();
    }

    public ValueTask<ReadOnlyMemory<byte>?> LookupNtOwfV2Async(
        string domain,
        string user,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!_keys.TryGetValue((domain, user), out var storedKey))
            return ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
        return ValueTask.FromResult<ReadOnlyMemory<byte>?>(new ReadOnlyMemory<byte>(storedKey.ToArray()));
    }
}
