namespace Smb.Client;

internal readonly struct ClientFileAllInformation
{
    private readonly ReadOnlyMemory<byte> _bytes;

    internal ClientFileBasicInformation Basic => ClientMetadataWire.DecodeBasic(_bytes.Span[..40]);
    internal ClientFileStandardInformation Standard => ClientMetadataWire.DecodeStandard(_bytes.Span[40..64]);
    internal long IndexNumber => ClientMetadataWire.DecodeInternal(_bytes.Span[64..72]);
    internal uint EaSize => ClientMetadataWire.DecodeEa(_bytes.Span[72..76]);
    internal uint AccessFlags => ClientMetadataWire.DecodeAccess(_bytes.Span[76..80]);
    internal long CurrentByteOffset => ClientMetadataWire.DecodePosition(_bytes.Span[80..88]);
    internal uint Mode => ClientMetadataWire.DecodeMode(_bytes.Span[88..92]);
    internal uint AlignmentRequirement => ClientMetadataWire.DecodeAlignment(_bytes.Span[92..96]);
    internal string Name => ClientMetadataWire.DecodeName(_bytes.Span[96..]);

    public ClientFileAllInformation(ReadOnlyMemory<byte> bytes)
    {
        _bytes = bytes;
    }
}