namespace Smb.Kerberos;

public sealed record PacDelegationInfo
{
    public string ProxyTarget { get; init; }
    public IReadOnlyList<string> Services { get; init; }

    public PacDelegationInfo(string ProxyTarget, IReadOnlyList<string> Services)
    {
        this.ProxyTarget = ProxyTarget;
        this.Services = Services;
    }

    public void Deconstruct(out string ProxyTarget, out IReadOnlyList<string> Services)
    {
        ProxyTarget = this.ProxyTarget;
        Services = this.Services;
    }
}
public sealed record PacDomainGroups
{
    public string DomainSid { get; init; }
    public IReadOnlyList<PacGroup> Groups { get; init; }

    public PacDomainGroups(string DomainSid, IReadOnlyList<PacGroup> Groups)
    {
        this.DomainSid = DomainSid;
        this.Groups = Groups;
    }

    public void Deconstruct(out string DomainSid, out IReadOnlyList<PacGroup> Groups)
    {
        DomainSid = this.DomainSid;
        Groups = this.Groups;
    }
}
public sealed record PacDeviceInfo
{
    public uint UserId { get; init; }
    public uint PrimaryGroupId { get; init; }
    public string AccountDomainSid { get; init; }
    public IReadOnlyList<PacGroup> AccountGroups { get; init; }
    public IReadOnlyList<PacExtraSid> ExtraSids { get; init; }
    public IReadOnlyList<PacDomainGroups> DomainGroups { get; init; }

    public PacDeviceInfo(
        uint UserId,
        uint PrimaryGroupId,
        string AccountDomainSid,
        IReadOnlyList<PacGroup> AccountGroups,
        IReadOnlyList<PacExtraSid> ExtraSids,
        IReadOnlyList<PacDomainGroups> DomainGroups)
    {
        this.UserId = UserId;
        this.PrimaryGroupId = PrimaryGroupId;
        this.AccountDomainSid = AccountDomainSid;
        this.AccountGroups = AccountGroups;
        this.ExtraSids = ExtraSids;
        this.DomainGroups = DomainGroups;
    }

    public void Deconstruct(
        out uint UserId,
        out uint PrimaryGroupId,
        out string AccountDomainSid,
        out IReadOnlyList<PacGroup> AccountGroups,
        out IReadOnlyList<PacExtraSid> ExtraSids,
        out IReadOnlyList<PacDomainGroups> DomainGroups)
    {
        UserId = this.UserId;
        PrimaryGroupId = this.PrimaryGroupId;
        AccountDomainSid = this.AccountDomainSid;
        AccountGroups = this.AccountGroups;
        ExtraSids = this.ExtraSids;
        DomainGroups = this.DomainGroups;
    }
}

public enum PacClaimType : ushort { Int64 = 1, UInt64 = 2, String = 3, Boolean = 6 }
public enum PacClaimsCompression : ushort { None = 0, Lznt1 = 2, Xpress = 3, XpressHuffman = 4 }

public sealed record PacClaim
{
    public string Id { get; init; }
    public PacClaimType Type { get; init; }
    public IReadOnlyList<object> Values { get; init; }

    public PacClaim(string Id, PacClaimType Type, IReadOnlyList<object> Values)
    {
        this.Id = Id;
        this.Type = Type;
        this.Values = Values;
    }

    public void Deconstruct(out string Id, out PacClaimType Type, out IReadOnlyList<object> Values)
    {
        Id = this.Id;
        Type = this.Type;
        Values = this.Values;
    }
}
public sealed record PacClaimSource
{
    public ushort Type { get; init; }
    public IReadOnlyList<PacClaim> Claims { get; init; }

    public PacClaimSource(ushort Type, IReadOnlyList<PacClaim> Claims)
    {
        this.Type = Type;
        this.Claims = Claims;
    }

    public void Deconstruct(out ushort Type, out IReadOnlyList<PacClaim> Claims)
    {
        Type = this.Type;
        Claims = this.Claims;
    }
}
public sealed record PacClaims
{
    public PacClaimsCompression Compression { get; init; }
    public uint UncompressedSize { get; init; }
    public IReadOnlyList<PacClaimSource> Sources { get; init; }
    public ushort MetadataReservedType { get; init; }
    public byte[] MetadataReserved { get; init; }
    public ushort SetReservedType { get; init; }
    public byte[] SetReserved { get; init; }

    public PacClaims(
        PacClaimsCompression Compression,
        uint UncompressedSize,
        IReadOnlyList<PacClaimSource> Sources,
        ushort MetadataReservedType,
        byte[] MetadataReserved,
        ushort SetReservedType,
        byte[] SetReserved)
    {
        this.Compression = Compression;
        this.UncompressedSize = UncompressedSize;
        this.Sources = Sources;
        this.MetadataReservedType = MetadataReservedType;
        this.MetadataReserved = MetadataReserved;
        this.SetReservedType = SetReservedType;
        this.SetReserved = SetReserved;
    }

    public void Deconstruct(
        out PacClaimsCompression Compression,
        out uint UncompressedSize,
        out IReadOnlyList<PacClaimSource> Sources,
        out ushort MetadataReservedType,
        out byte[] MetadataReserved,
        out ushort SetReservedType,
        out byte[] SetReserved)
    {
        Compression = this.Compression;
        UncompressedSize = this.UncompressedSize;
        Sources = this.Sources;
        MetadataReservedType = this.MetadataReservedType;
        MetadataReserved = this.MetadataReserved;
        SetReservedType = this.SetReservedType;
        SetReserved = this.SetReserved;
    }
}

public sealed partial class KerberosPac
{
    public static PacDelegationInfo DecodeDelegationInfo(ReadOnlySpan<byte> encoding)
    {
        var ndr = new PacNdrReader(encoding);
        var targetPointer = ndr.StringPointer();
        var count = ndr.UInt();
        var array = ndr.UInt();
        var target = ndr.ReadString(targetPointer);
        if (array == 0)
            return new PacDelegationInfo(target, []);
        var size = ndr.ReadArrayCount(count, 8);
        var pointers = new uint[size];
        for (var index = 0; index < pointers.Length; index++)
            pointers[index] = ndr.StringPointer();
        var services = new string[size];
        for (var index = 0; index < pointers.Length; index++)
            services[index] = ndr.ReadString(pointers[index]);
        return new PacDelegationInfo(target, Array.AsReadOnly(services));
    }

    public static PacDeviceInfo DecodeDeviceInfo(ReadOnlySpan<byte> encoding)
    {
        var ndr = new PacNdrReader(encoding);
        var userId = ndr.UInt();
        var primaryGroupId = ndr.UInt();
        var sidPointer = ndr.UInt();
        var groupCount = ndr.UInt();
        var groupPointer = ndr.UInt();
        var extraCount = ndr.UInt();
        var extraPointer = ndr.UInt();
        var domainCount = ndr.UInt();
        var domainPointer = ndr.UInt();
        var accountSid = ndr.ReadSid(sidPointer);
        var accountGroups = ndr.ReadGroups(groupPointer, groupCount);
        var extraSids = ndr.ReadExtraSids(extraPointer, extraCount);
        if (domainPointer == 0)
            return new PacDeviceInfo(userId, primaryGroupId, accountSid, accountGroups, extraSids, []);
        var domains = ndr.ReadArrayCount(domainCount, 12);
        var references = new (uint Sid, uint Count, uint Groups)[domains];
        for (var index = 0; index < references.Length; index++)
            references[index] = (ndr.UInt(), ndr.UInt(), ndr.UInt());
        var groups = new PacDomainGroups[domains];
        for (var index = 0; index < references.Length; index++)
        {
            var (sid, count, pointer) = references[index];
            groups[index] = new PacDomainGroups(ndr.ReadSid(sid), ndr.ReadGroups(pointer, count));
        }
        return new PacDeviceInfo(userId, primaryGroupId, accountSid, accountGroups, extraSids, Array.AsReadOnly(groups));
    }

    public static PacClaims DecodeClaims(ReadOnlySpan<byte> encoding)
    {
        var ndr = new PacNdrReader(encoding);
        var size = ndr.UInt();
        var pointer = ndr.UInt();
        var compression = (PacClaimsCompression)ndr.UShort();
        var uncompressed = ndr.UInt();
        var metadataReservedType = ndr.UShort();
        var metadataReservedSize = ndr.UInt();
        var metadataReservedPointer = ndr.UInt();
        var set = ndr.ReadBytes(pointer, size);
        var metadataReserved = ndr.ReadBytes(metadataReservedPointer, metadataReservedSize).ToArray();
        if (compression == PacClaimsCompression.XpressHuffman)
            set = PacHpackHuffman.Decode(set);
        else if (compression != PacClaimsCompression.None)
            throw new FormatException($"Unsupported PAC claims compression format {(ushort)compression}.");

        var claims = new PacNdrReader(set);
        var count = claims.UInt();
        var sourcesPointer = claims.UInt();
        var setReservedType = claims.UShort();
        var setReservedSize = claims.UInt();
        var setReservedPointer = claims.UInt();
        var sources = ReadClaimSources(ref claims, sourcesPointer, count);
        var setReserved = claims.ReadBytes(setReservedPointer, setReservedSize).ToArray();
        return new PacClaims(compression, uncompressed, sources, metadataReservedType, metadataReserved, setReservedType, setReserved);
    }

    private static IReadOnlyList<PacClaimSource> ReadClaimSources(ref PacNdrReader ndr, uint pointer, uint length)
    {
        if (pointer == 0)
            return [];
        var size = ndr.ReadArrayCount(length, 12);
        var references = new (ushort Source, uint Count, uint Claims)[size];
        for (var index = 0; index < references.Length; index++)
            references[index] = (ndr.UShort(), ndr.UInt(), ndr.UInt());
        var sources = new PacClaimSource[size];
        for (var index = 0; index < references.Length; index++)
        {
            var (source, count, claims) = references[index];
            sources[index] = new PacClaimSource(source, ReadClaims(ref ndr, claims, count));
        }
        return Array.AsReadOnly(sources);
    }

    private static IReadOnlyList<PacClaim> ReadClaims(ref PacNdrReader ndr, uint pointer, uint length)
    {
        if (pointer == 0)
            return [];
        var size = ndr.ReadArrayCount(length, 16);
        var references = new (uint Id, PacClaimType Type, uint Count, uint Values)[size];
        for (var index = 0; index < references.Length; index++)
        {
            var id = ndr.UInt();
            var type = (PacClaimType)ndr.UShort();
            if ((PacClaimType)ndr.UShort() != type)
                throw new FormatException("Inconsistent PAC claim type.");
            references[index] = (id, type, ndr.UInt(), ndr.UInt());
        }

        var claims = new PacClaim[size];
        for (var index = 0; index < references.Length; index++)
        {
            var (id, type, count, values) = references[index];
            var name = ndr.ReadString(id);
            claims[index] = new PacClaim(name, type, ReadClaimValues(ref ndr, type, values, count));
        }
        return Array.AsReadOnly(claims);
    }

    private static IReadOnlyList<object> ReadClaimValues(ref PacNdrReader ndr, PacClaimType type, uint pointer, uint length)
    {
        if (pointer == 0)
            return [];
        if (type == PacClaimType.String)
        {
            var size = ndr.ReadArrayCount(length, 4);
            var references = new uint[size];
            for (var index = 0; index < references.Length; index++)
                references[index] = ndr.UInt();
            var strings = new string[size];
            for (var index = 0; index < references.Length; index++)
                strings[index] = ndr.ReadString(references[index]);
            return Array.AsReadOnly(strings);
        }

        var itemSize = type switch
        {
            PacClaimType.Int64 or PacClaimType.UInt64 => 8,
            PacClaimType.Boolean => 1,
            _ => throw new FormatException($"Unsupported PAC claim type {(ushort)type}.")
        };
        var count = ndr.ReadArrayCount(length, itemSize);
        var values = new object[count];
        for (var index = 0; index < values.Length; index++)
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
