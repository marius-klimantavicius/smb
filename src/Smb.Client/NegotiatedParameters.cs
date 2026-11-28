using Smb.Cryptography;

namespace Smb.Client;

internal readonly record struct NegotiatedParameters
{
    public SmbDialect Dialect { get; init; }
    public bool RequireSigning { get; init; }
    public uint Capabilities { get; init; }
    public uint MaxTransactSize { get; init; }
    public uint MaxReadSize { get; init; }
    public uint MaxWriteSize { get; init; }
    public bool UsePreauthentication { get; init; }
    public SmbCipherAlgorithm? Cipher { get; init; }

    public NegotiatedParameters(SmbDialect dialect, bool requireSigning, uint capabilities, uint maxTransactSize, uint maxReadSize, uint maxWriteSize, bool usePreauthentication, SmbCipherAlgorithm? cipher)
    {
        Dialect = dialect;
        RequireSigning = requireSigning;
        Capabilities = capabilities;
        MaxTransactSize = maxTransactSize;
        MaxReadSize = maxReadSize;
        MaxWriteSize = maxWriteSize;
        UsePreauthentication = usePreauthentication;
        Cipher = cipher;
    }
}