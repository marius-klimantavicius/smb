namespace Smb.Kerberos;

public sealed record PacDelegationInfo(string ProxyTarget, IReadOnlyList<string> Services);
public sealed record PacDomainGroups(string DomainSid, IReadOnlyList<PacGroup> Groups);
public sealed record PacDeviceInfo(uint UserId, uint PrimaryGroupId, string AccountDomainSid,
    IReadOnlyList<PacGroup> AccountGroups, IReadOnlyList<PacExtraSid> ExtraSids, IReadOnlyList<PacDomainGroups> DomainGroups);

public enum PacClaimType : ushort { Int64 = 1, UInt64 = 2, String = 3, Boolean = 6 }
public enum PacClaimsCompression : ushort { None = 0, Lznt1 = 2, Xpress = 3, XpressHuffman = 4 }

public sealed record PacClaim(string Id, PacClaimType Type, IReadOnlyList<object> Values);
public sealed record PacClaimSource(ushort Type, IReadOnlyList<PacClaim> Claims);
public sealed record PacClaims(PacClaimsCompression Compression, uint UncompressedSize,
    IReadOnlyList<PacClaimSource> Sources, ushort MetadataReservedType, byte[] MetadataReserved,
    ushort SetReservedType, byte[] SetReserved);

public sealed partial class KerberosPac
{
    public static PacDelegationInfo DecodeDelegationInfo(ReadOnlySpan<byte> encoding)
    {
        var ndr = new PacNdrReader(encoding);
        uint targetPointer = ndr.StringPointer();
        uint count = ndr.UInt();
        uint array = ndr.UInt();
        string target = ndr.ReadString(targetPointer);
        if (array == 0)
            return new(target, []);
        uint size = ndr.ReadArrayCount(count, 8);
        var pointers = new uint[size];
        for (int index = 0; index < pointers.Length; index++)
            pointers[index] = ndr.StringPointer();
        var services = new string[size];
        for (int index = 0; index < pointers.Length; index++)
            services[index] = ndr.ReadString(pointers[index]);
        return new(target, Array.AsReadOnly(services));
    }

    public static PacDeviceInfo DecodeDeviceInfo(ReadOnlySpan<byte> encoding)
    {
        var ndr = new PacNdrReader(encoding);
        uint userId = ndr.UInt();
        uint primaryGroupId = ndr.UInt();
        uint sidPointer = ndr.UInt();
        uint groupCount = ndr.UInt();
        uint groupPointer = ndr.UInt();
        uint extraCount = ndr.UInt();
        uint extraPointer = ndr.UInt();
        uint domainCount = ndr.UInt();
        uint domainPointer = ndr.UInt();
        string accountSid = ndr.ReadSid(sidPointer);
        IReadOnlyList<PacGroup> accountGroups = ndr.ReadGroups(groupPointer, groupCount);
        IReadOnlyList<PacExtraSid> extraSids = ndr.ReadExtraSids(extraPointer, extraCount);
        if (domainPointer == 0)
            return new(userId, primaryGroupId, accountSid, accountGroups, extraSids, []);
        uint domains = ndr.ReadArrayCount(domainCount, 12);
        var references = new (uint Sid, uint Count, uint Groups)[domains];
        for (int index = 0; index < references.Length; index++)
            references[index] = (ndr.UInt(), ndr.UInt(), ndr.UInt());
        var groups = new PacDomainGroups[domains];
        for (int index = 0; index < references.Length; index++)
        {
            var (sid, count, pointer) = references[index];
            groups[index] = new(ndr.ReadSid(sid), ndr.ReadGroups(pointer, count));
        }
        return new(userId, primaryGroupId, accountSid, accountGroups, extraSids, Array.AsReadOnly(groups));
    }

    public static PacClaims DecodeClaims(ReadOnlySpan<byte> encoding)
    {
        var ndr = new PacNdrReader(encoding);
        uint size = ndr.UInt();
        uint pointer = ndr.UInt();
        var compression = (PacClaimsCompression)ndr.UShort();
        uint uncompressed = ndr.UInt();
        ushort metadataReservedType = ndr.UShort();
        uint metadataReservedSize = ndr.UInt();
        uint metadataReservedPointer = ndr.UInt();
        ReadOnlySpan<byte> set = ndr.ReadBytes(pointer, size);
        byte[] metadataReserved = ndr.ReadBytes(metadataReservedPointer, metadataReservedSize).ToArray();
        if (compression == PacClaimsCompression.XpressHuffman)
            set = PacHpackHuffman.Decode(set);
        else if (compression != PacClaimsCompression.None)
            throw new FormatException($"Unsupported PAC claims compression format {(ushort)compression}.");

        var claims = new PacNdrReader(set);
        uint count = claims.UInt();
        uint sourcesPointer = claims.UInt();
        ushort setReservedType = claims.UShort();
        uint setReservedSize = claims.UInt();
        uint setReservedPointer = claims.UInt();
        IReadOnlyList<PacClaimSource> sources = ReadClaimSources(ref claims, sourcesPointer, count);
        byte[] setReserved = claims.ReadBytes(setReservedPointer, setReservedSize).ToArray();
        return new(compression, uncompressed, sources, metadataReservedType, metadataReserved, setReservedType, setReserved);
    }

    private static IReadOnlyList<PacClaimSource> ReadClaimSources(ref PacNdrReader ndr, uint pointer, uint length)
    {
        if (pointer == 0)
            return [];
        uint size = ndr.ReadArrayCount(length, 12);
        var references = new (ushort Source, uint Count, uint Claims)[size];
        for (int index = 0; index < references.Length; index++)
            references[index] = (ndr.UShort(), ndr.UInt(), ndr.UInt());
        var sources = new PacClaimSource[size];
        for (int index = 0; index < references.Length; index++)
        {
            var (source, count, claims) = references[index];
            sources[index] = new(source, ReadClaims(ref ndr, claims, count));
        }
        return Array.AsReadOnly(sources);
    }

    private static IReadOnlyList<PacClaim> ReadClaims(ref PacNdrReader ndr, uint pointer, uint length)
    {
        if (pointer == 0)
            return [];
        uint size = ndr.ReadArrayCount(length, 16);
        var references = new (uint Id, PacClaimType Type, uint Count, uint Values)[size];
        for (int index = 0; index < references.Length; index++)
        {
            uint id = ndr.UInt();
            var type = (PacClaimType)ndr.UShort();
            if ((PacClaimType)ndr.UShort() != type)
                throw new FormatException("Inconsistent PAC claim type.");
            references[index] = (id, type, ndr.UInt(), ndr.UInt());
        }

        var claims = new PacClaim[size];
        for (int index = 0; index < references.Length; index++)
        {
            var (id, type, count, values) = references[index];
            string name = ndr.ReadString(id);
            claims[index] = new(name, type, ReadClaimValues(ref ndr, type, values, count));
        }
        return Array.AsReadOnly(claims);
    }

    private static IReadOnlyList<object> ReadClaimValues(ref PacNdrReader ndr, PacClaimType type, uint pointer, uint length)
    {
        if (pointer == 0)
            return [];
        if (type == PacClaimType.String)
        {
            uint size = ndr.ReadArrayCount(length, 4);
            var references = new uint[size];
            for (int index = 0; index < references.Length; index++)
                references[index] = ndr.UInt();
            var strings = new string[size];
            for (int index = 0; index < references.Length; index++)
                strings[index] = ndr.ReadString(references[index]);
            return Array.AsReadOnly(strings);
        }

        int itemSize = type switch
        {
            PacClaimType.Int64 or PacClaimType.UInt64 => 8,
            PacClaimType.Boolean => 1,
            _ => throw new FormatException($"Unsupported PAC claim type {(ushort)type}.")
        };
        uint count = ndr.ReadArrayCount(length, itemSize);
        var values = new object[count];
        for (int index = 0; index < values.Length; index++)
        {
            values[index] = type switch
            {
                PacClaimType.Boolean => ndr.Byte() != 0,
                PacClaimType.Int64 => unchecked((long)ndr.ULong()),
                _ => ndr.ULong()
            };
        }
        return Array.AsReadOnly(values);
    }
}
