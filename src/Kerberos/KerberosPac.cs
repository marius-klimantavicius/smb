using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;

namespace Smb.Kerberos;

public sealed record PacBuffer
{
    public uint Type { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    /// <summary>Gets the encoded byte offset from the beginning of the PAC. A manually constructed buffer defaults to zero.</summary>
    public ulong Offset { get; internal init; }

    public PacBuffer(uint type, ReadOnlyMemory<byte> data)
    {
        Type = type;
        Data = data;
    }

    public void Deconstruct(out uint type, out ReadOnlyMemory<byte> data)
    {
        type = Type;
        data = Data;
    }

    // Preserve value equality for callers that construct a buffer from its type and data.
    public bool Equals(PacBuffer? other) => other is not null && Type == other.Type && Data.Equals(other.Data);
    public override int GetHashCode() => HashCode.Combine(Type, Data);
}

public sealed record PacClientInfo
{
    public long FileTime { get; init; }
    public string Name { get; init; }

    /// <summary>Gets the encoded client name length in bytes.</summary>
    public ushort NameLength { get; init; }

    public PacClientInfo(long fileTime, string name)
    {
        FileTime = fileTime;
        Name = name;
    }

    public void Deconstruct(out long fileTime, out string name)
    {
        fileTime = FileTime;
        name = Name;
    }
}

public sealed record PacUpnDnsInfo
{
    public string Upn { get; init; }
    public string DnsDomain { get; init; }
    public uint Flags { get; init; }

    /// <summary>Gets the encoded UPN length in bytes.</summary>
    public ushort UpnLength { get; init; }

    /// <summary>Gets the byte offset of the UPN from the start of this PAC buffer.</summary>
    public ushort UpnOffset { get; init; }

    /// <summary>Gets the encoded DNS domain name length in bytes.</summary>
    public ushort DnsDomainNameLength { get; init; }

    /// <summary>Gets the byte offset of the DNS domain name from the start of this PAC buffer.</summary>
    public ushort DnsDomainNameOffset { get; init; }

    public PacUpnDnsInfo(string upn, string dnsDomain, uint flags)
    {
        Upn = upn;
        DnsDomain = dnsDomain;
        Flags = flags;
    }
}

public sealed record PacSignatureData
{
    public uint SignatureType { get; init; }
    public ReadOnlyMemory<byte> Signature { get; init; }
    public ushort RodcIdentifier { get; init; }
    public ReadOnlyMemory<byte> ZeroedBuffer { get; init; }

    public PacSignatureData(uint signatureType, ReadOnlyMemory<byte> signature, ushort rodcIdentifier, ReadOnlyMemory<byte> zeroedBuffer)
    {
        SignatureType = signatureType;
        Signature = signature;
        RodcIdentifier = rodcIdentifier;
        ZeroedBuffer = zeroedBuffer;
    }
}
public sealed record PacGroup
{
    public uint RelativeId { get; init; }
    public uint Attributes { get; init; }

    public PacGroup(uint relativeId, uint attributes)
    {
        RelativeId = relativeId;
        Attributes = attributes;
    }
}
public sealed record PacExtraSid
{
    public string Sid { get; init; }
    public uint Attributes { get; init; }

    public PacExtraSid(string sid, uint attributes)
    {
        Sid = sid;
        Attributes = attributes;
    }
}

/// <summary>Bit indices in <see cref="PacLogonInfo.UserFlags"/>, ordered from the most significant bit.</summary>
public static class PacUserFlagIndex
{
    public const int Guest = 31;
    public const int NoEncryptionAvailable = 30;
    public const int LanManagerKey = 28;
    public const int ExtraSids = 26;
    public const int SubAuth = 25;
    public const int MachineAccount = 24;
    public const int DcNtlm2 = 23;
    public const int ResourceGroupIds = 22;
    public const int ProfilePath = 21;
    public const int Ntlm2NtChallengeResponse = 20;
    public const int Lm2LmChallengeResponse = 19;
    public const int AuthLmChallengeResponseKeyNtChallengeResponse = 18;
}

public sealed record PacLogonInfo
{
    public long LogOnTime { get; init; }
    public long LogOffTime { get; init; }
    public long KickOffTime { get; init; }
    public long PasswordLastSet { get; init; }
    public long PasswordCanChange { get; init; }
    public long PasswordMustChange { get; init; }
    public string EffectiveName { get; init; }
    public string FullName { get; init; }
    public string LogonScript { get; init; }
    public string ProfilePath { get; init; }
    public string HomeDirectory { get; init; }
    public string HomeDirectoryDrive { get; init; }
    public ushort LogonCount { get; init; }
    public ushort BadPasswordCount { get; init; }
    public uint UserId { get; init; }
    public uint PrimaryGroupId { get; init; }
    public uint UserFlags { get; init; }
    public string LogonServer { get; init; }
    public string LogonDomainName { get; init; }
    public string LogonDomainSid { get; init; }
    public uint UserAccountControl { get; init; }
    public uint SubAuthStatus { get; init; }
    public long LastSuccessfulLogon { get; init; }
    public long LastFailedLogon { get; init; }
    public uint FailedLogonCount { get; init; }
    public IReadOnlyList<PacGroup> Groups { get; init; }
    public IReadOnlyList<PacExtraSid> ExtraSids { get; init; }
    public string ResourceGroupDomainSid { get; init; }
    public IReadOnlyList<PacGroup> ResourceGroups { get; init; }

    /// <summary>Gets the two reserved 32-bit words that follow the logon domain SID pointer.</summary>
    public (uint First, uint Second) Reserved1 { get; init; }

    /// <summary>Gets the reserved 32-bit word that follows the failed logon count.</summary>
    public uint Reserved3 { get; init; }

    public PacLogonInfo(
        long logOnTime,
        long logOffTime,
        long kickOffTime,
        long passwordLastSet,
        long passwordCanChange,
        long passwordMustChange,
        string effectiveName,
        string fullName,
        string logonScript,
        string profilePath,
        string homeDirectory,
        string homeDirectoryDrive,
        ushort logonCount,
        ushort badPasswordCount,
        uint userId,
        uint primaryGroupId,
        uint userFlags,
        string logonServer,
        string logonDomainName,
        string logonDomainSid,
        uint userAccountControl,
        uint subAuthStatus,
        long lastSuccessfulLogon,
        long lastFailedLogon,
        uint failedLogonCount,
        IReadOnlyList<PacGroup> groups,
        IReadOnlyList<PacExtraSid> extraSids,
        string resourceGroupDomainSid,
        IReadOnlyList<PacGroup> resourceGroups)
    {
        LogOnTime = logOnTime;
        LogOffTime = logOffTime;
        KickOffTime = kickOffTime;
        PasswordLastSet = passwordLastSet;
        PasswordCanChange = passwordCanChange;
        PasswordMustChange = passwordMustChange;
        EffectiveName = effectiveName;
        FullName = fullName;
        LogonScript = logonScript;
        ProfilePath = profilePath;
        HomeDirectory = homeDirectory;
        HomeDirectoryDrive = homeDirectoryDrive;
        LogonCount = logonCount;
        BadPasswordCount = badPasswordCount;
        UserId = userId;
        PrimaryGroupId = primaryGroupId;
        UserFlags = userFlags;
        LogonServer = logonServer;
        LogonDomainName = logonDomainName;
        LogonDomainSid = logonDomainSid;
        UserAccountControl = userAccountControl;
        SubAuthStatus = subAuthStatus;
        LastSuccessfulLogon = lastSuccessfulLogon;
        LastFailedLogon = lastFailedLogon;
        FailedLogonCount = failedLogonCount;
        Groups = groups;
        ExtraSids = extraSids;
        ResourceGroupDomainSid = resourceGroupDomainSid;
        ResourceGroups = resourceGroups;
    }

    public IReadOnlyList<string> GetGroupSids()
    {
        var result = Groups.Select(group => FormatGroup(LogonDomainSid, group.RelativeId)).ToList();
        var seen = new HashSet<string>(result, StringComparer.Ordinal);
        foreach (var extra in ExtraSids)
        {
            if (seen.Add(extra.Sid))
                result.Add(extra.Sid);
        }

        foreach (var resource in ResourceGroups)
        {
            var sid = FormatGroup(ResourceGroupDomainSid, resource.RelativeId);
            if (seen.Add(sid))
                result.Add(sid);
        }

        return result.AsReadOnly();
    }

    private static string FormatGroup(string domain, uint relativeId) => string.Concat(domain, "-", relativeId.ToString(CultureInfo.InvariantCulture));
}

public sealed partial class KerberosPac
{
    private readonly byte[] _encoded;
    public uint Version { get; }
    public IReadOnlyList<PacBuffer> Buffers { get; }

    /// <summary>Gets the complete original PAC encoding copied by <see cref="Decode"/>, including padding and bytes outside the listed buffers.</summary>
    public ReadOnlyMemory<byte> Data => _encoded;

    private KerberosPac(byte[] encoded, uint version, PacBuffer[] buffers)
    {
        _encoded = encoded;
        Version = version;
        Buffers = Array.AsReadOnly(buffers);
    }

    public static KerberosPac Decode(ReadOnlyMemory<byte> encoding)
    {
        if (encoding.Length < 8)
            throw new FormatException("Truncated PAC header.");

        var bytes = encoding.ToArray();
        var count = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        var version = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4));
        if (count > (bytes.Length - 8) / 16)
            throw new FormatException("Truncated PAC buffer directory.");

        var buffers = new PacBuffer[count];
        for (var index = 0; index < buffers.Length; index++)
        {
            ReadOnlySpan<byte> entry = bytes.AsSpan(8 + 16 * index, 16);

            var type = BinaryPrimitives.ReadUInt32LittleEndian(entry);
            var size = BinaryPrimitives.ReadUInt32LittleEndian(entry[4..]);
            var offset = BinaryPrimitives.ReadUInt64LittleEndian(entry[8..]);
            if (offset > (uint)bytes.Length || size > (uint)bytes.Length - offset)
                throw new FormatException("A PAC buffer exceeds the encoded PAC.");

            buffers[index] = new PacBuffer(type, bytes.AsMemory((int)offset, (int)size)) { Offset = offset };
        }

        return new KerberosPac(bytes, version, buffers);
    }

    public VerifiedKerberosPac Verify(EncryptionKey serviceKey, Action<string>? logger = null) => VerifyWithChecksumInput(serviceKey, logger).Pac;

    /// <summary>Verifies the decoded PAC and returns the read-only input used to verify its service checksum.</summary>
    /// <remarks>
    /// The checksum input is a separate copy of the complete encoding passed to <see cref="Decode"/>.
    /// Only the signature bytes of the first server and KDC checksum buffers are cleared.
    /// The checksum input is returned only after successful verification.
    /// </remarks>
    public (VerifiedKerberosPac Pac, ReadOnlyMemory<byte> ChecksumInput) VerifyWithChecksumInput(EncryptionKey serviceKey, Action<string>? logger = null)
    {
        PacLogonInfo? logon = null;
        PacClientInfo? client = null;
        PacUpnDnsInfo? upn = null;
        PacDelegationInfo? delegation = null;
        PacDeviceInfo? device = null;
        PacClaims? clientClaims = null;
        PacClaims? deviceClaims = null;
        KerberosChecksum? server = null;
        KerberosChecksum? kdc = null;

        var zeroed = _encoded.ToArray();
        foreach (var buffer in Buffers)
        {
            switch (buffer.Type)
            {
                case 1 when logon is null:
                    logon = DecodeLogonInfo(buffer.Data.Span);
                    break;

                case 6 when server is null:
                    server = ZeroSignature(zeroed.AsSpan((int)buffer.Offset, buffer.Data.Length));
                    break;

                case 7 when kdc is null:
                    kdc = ZeroSignature(zeroed.AsSpan((int)buffer.Offset, buffer.Data.Length));
                    break;

                case 10 when client is null:
                    client = DecodeClientInfo(buffer.Data.Span);
                    break;

                case 11 when delegation is null:
                    try
                    {
                        delegation = DecodeDelegationInfo(buffer.Data.Span);
                    }
                    catch (FormatException ex)
                    {
                        logger?.Invoke(ex.Message);
                    }

                    break;

                case 12 when upn is null:
                    try
                    {
                        upn = DecodeUpnDnsInfo(buffer.Data.Span);
                    }
                    catch (FormatException ex)
                    {
                        logger?.Invoke(ex.Message);
                    }

                    break;

                case 13 when clientClaims is null && !buffer.Data.IsEmpty:
                    try
                    {
                        clientClaims = DecodeClaims(buffer.Data.Span);
                    }
                    catch (FormatException ex)
                    {
                        logger?.Invoke(ex.Message);
                    }

                    break;

                case 14 when device is null:
                    try
                    {
                        device = DecodeDeviceInfo(buffer.Data.Span);
                    }
                    catch (FormatException ex)
                    {
                        logger?.Invoke(ex.Message);
                    }

                    break;

                case 15 when deviceClaims is null:
                    try
                    {
                        deviceClaims = DecodeClaims(buffer.Data.Span);
                    }
                    catch (FormatException ex)
                    {
                        logger?.Invoke(ex.Message);
                    }

                    break;
            }
        }

        if (logon is null || server is null || kdc is null || client is null)
            throw new FormatException("The PAC lacks its required logon, signature, or client information.");
        if (!KerberosCryptography.VerifyChecksum(zeroed, serviceKey, 17, server))
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "PAC service checksum verification failed.");

        return (new VerifiedKerberosPac(logon, client, upn, logon.GetGroupSids()) { Delegation = delegation, Device = device, ClientClaims = clientClaims, DeviceClaims = deviceClaims, }, zeroed);
    }

    public static PacLogonInfo DecodeLogonInfo(ReadOnlySpan<byte> encoding)
    {
        var ndr = new PacNdrReader(encoding);
        var logon = ndr.FileTime();
        var logoff = ndr.FileTime();
        var kickoff = ndr.FileTime();
        var passwordSet = ndr.FileTime();
        var passwordCan = ndr.FileTime();
        var passwordMust = ndr.FileTime();
        Span<uint> namePointers = stackalloc uint[6];
        for (var i = 0; i < namePointers.Length; i++)
            namePointers[i] = ndr.StringPointer();

        var logonCount = ndr.UShort();
        var badPasswordCount = ndr.UShort();
        var userId = ndr.UInt();
        var primaryGroupId = ndr.UInt();
        var groupCount = ndr.UInt();
        var groupsPointer = ndr.UInt();
        var userFlags = ndr.UInt();
        ndr.Skip(16);

        var serverPointer = ndr.StringPointer();
        var domainPointer = ndr.StringPointer();
        var domainSidPointer = ndr.UInt();
        (uint First, uint Second) reserved1 = (ndr.UInt(), ndr.UInt());

        var userAccountControl = ndr.UInt();
        var subAuthenticationStatus = ndr.UInt();
        var lastSuccessful = ndr.FileTime();
        var lastFailed = ndr.FileTime();
        var failedLogonCount = ndr.UInt();
        var reserved3 = ndr.UInt();
        var extraSidCount = ndr.UInt();
        var extraSidPointer = ndr.UInt();
        var resourceSidPointer = ndr.UInt();
        var resourceGroupCount = ndr.UInt();
        var resourceGroupPointer = ndr.UInt();

        var names = new string[namePointers.Length];
        for (var i = 0; i < names.Length; i++)
            names[i] = ndr.ReadString(namePointers[i]);

        var groups = ndr.ReadGroups(groupsPointer, groupCount);
        var server = ndr.ReadString(serverPointer);
        var domain = ndr.ReadString(domainPointer);
        var domainSid = ndr.ReadSid(domainSidPointer);
        var extra = ndr.ReadExtraSids(extraSidPointer, extraSidCount);
        var resourceSid = ndr.ReadSid(resourceSidPointer);
        var resource = ndr.ReadGroups(resourceGroupPointer, resourceGroupCount);

        return new PacLogonInfo(logon, logoff, kickoff, passwordSet, passwordCan, passwordMust,
            names[0], names[1], names[2], names[3], names[4], names[5], logonCount, badPasswordCount,
            userId, primaryGroupId, userFlags, server, domain, domainSid,
            userAccountControl, subAuthenticationStatus, lastSuccessful, lastFailed, failedLogonCount,
            groups, extra, resourceSid, resource)
        {
            Reserved1 = reserved1,
            Reserved3 = reserved3,
        };
    }

    public static PacClientInfo DecodeClientInfo(ReadOnlySpan<byte> data)
    {
        if (data.Length < 10)
            throw new FormatException("Truncated PAC client information.");

        var fileTime = BinaryPrimitives.ReadInt64LittleEndian(data);
        var nameLength = BinaryPrimitives.ReadUInt16LittleEndian(data[8..]);
        return new PacClientInfo(fileTime, DecodeUnicode(data, 10, nameLength)) { NameLength = nameLength };
    }

    public static PacUpnDnsInfo DecodeUpnDnsInfo(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12)
            throw new FormatException("Truncated PAC UPN and DNS information.");

        var upnLength = BinaryPrimitives.ReadUInt16LittleEndian(data);
        var upnOffset = BinaryPrimitives.ReadUInt16LittleEndian(data[2..]);
        var dnsLength = BinaryPrimitives.ReadUInt16LittleEndian(data[4..]);
        var dnsOffset = BinaryPrimitives.ReadUInt16LittleEndian(data[6..]);
        var flags = BinaryPrimitives.ReadUInt32LittleEndian(data[8..]);
        return new PacUpnDnsInfo(DecodeUnicode(data, upnOffset, upnLength), DecodeUnicode(data, dnsOffset, dnsLength), flags)
        {
            UpnLength = upnLength,
            UpnOffset = upnOffset,
            DnsDomainNameLength = dnsLength,
            DnsDomainNameOffset = dnsOffset,
        };
    }

    public static PacSignatureData DecodeSignatureData(ReadOnlySpan<byte> data)
    {
        var type = ReadSignatureType(data);
        var size = type switch { KerberosIana.ChecksumType.KERB_CHECKSUM_HMAC_MD5_UNSIGNED => 16, KerberosIana.ChecksumType.HMAC_SHA1_96_AES128 or KerberosIana.ChecksumType.HMAC_SHA1_96_AES256 => 12, _ => 0, };
        var zeroed = data.ToArray();
        var signature = CopyAndZeroSignature(zeroed, size);
        var rodcOffset = sizeof(uint) + size;
        var rodc = data.Length - rodcOffset >= sizeof(ushort) ? BinaryPrimitives.ReadUInt16LittleEndian(data[rodcOffset..]) : (ushort)0;
        return new PacSignatureData(type, signature, rodc, zeroed);
    }

    internal static VerifiedKerberosPac? FindAndVerify(IReadOnlyList<AuthorizationData> data, EncryptionKey serviceKey, Action<string>? logger)
    {
        foreach (var entry in data)
        {
            if (entry.Type != 1)
                continue;

            IReadOnlyList<AuthorizationData> content;
            try
            {
                content = AuthorizationData.Decode(entry.Data);
            }
            catch (Exception ex) when (ex is AsnContentException or OverflowException)
            {
                logger?.Invoke(ex.Message);
                continue;
            }

            if (content.FirstOrDefault() is { Type: 128 } pac)
                return Decode(pac.Data).Verify(serviceKey, logger);
        }

        return null;
    }

    private static string DecodeUnicode(ReadOnlySpan<byte> data, int offset, int size)
    {
        if (offset > data.Length || size > data.Length - offset)
            throw new FormatException("A PAC Unicode value exceeds its data buffer.");

        return Encoding.Unicode.GetString(data.Slice(offset, size & ~1));
    }

    private static KerberosChecksum ZeroSignature(Span<byte> buffer)
    {
        var type = unchecked((int)ReadSignatureType(buffer));
        var size = KerberosCryptography.GetChecksumProfile(type).ChecksumSize;
        return new KerberosChecksum(type, CopyAndZeroSignature(buffer, size));
    }

    private static uint ReadSignatureType(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < sizeof(uint))
            throw new FormatException("Truncated PAC signature.");

        return BinaryPrimitives.ReadUInt32LittleEndian(buffer);
    }

    private static byte[] CopyAndZeroSignature(Span<byte> buffer, int size)
    {
        if (buffer.Length - sizeof(uint) < size)
            throw new FormatException("Truncated PAC signature checksum.");

        var signature = buffer.Slice(sizeof(uint), size);
        var value = signature.ToArray();
        signature.Clear();
        return value;
    }

    private ref struct PacNdrReader
    {
        private readonly ReadOnlySpan<byte> _bytes;
        private readonly bool _littleEndian;
        private int _position;

        internal PacNdrReader(ReadOnlySpan<byte> bytes)
        {
            _bytes = bytes;
            if (bytes.Length < 20 || bytes[0] != 1 || (bytes[1] >> 4) > 1)
                throw new FormatException("Invalid PAC NDR header.");

            _littleEndian = (bytes[1] >> 4) == 1;
            _position = 2;
            if (UShort() != 8)
                throw new FormatException("Invalid PAC NDR header length.");

            _position = 8;

            var objectLength = UInt();
            if (objectLength % 8 != 0 || objectLength > bytes.Length - 16)
                throw new FormatException("Invalid PAC NDR object length.");

            _position = 20;
        }

        internal uint UInt()
        {
            var input = Take(4, 4);
            return _littleEndian ? BinaryPrimitives.ReadUInt32LittleEndian(input) : BinaryPrimitives.ReadUInt32BigEndian(input);
        }

        internal byte Byte() => Take(1, 1)[0];

        internal ulong ULong()
        {
            var input = Take(8, 8);
            return _littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(input) : BinaryPrimitives.ReadUInt64BigEndian(input);
        }

        internal ReadOnlySpan<byte> ReadBytes(uint pointer, uint length) => pointer == 0 ? [] : Take((int)ReadArrayCount(length, 1), 1);

        internal ushort UShort()
        {
            var input = Take(2, 2);
            return _littleEndian ? BinaryPrimitives.ReadUInt16LittleEndian(input) : BinaryPrimitives.ReadUInt16BigEndian(input);
        }

        internal long FileTime()
        {
            var low = UInt();
            return unchecked((long)(((ulong)UInt() << 32) | low));
        }

        internal uint StringPointer()
        {
            UShort();
            UShort();
            return UInt();
        }

        internal string ReadString(uint pointer)
        {
            if (pointer == 0)
                return string.Empty;

            var max = UInt();
            var offset = UInt();
            var count = UInt();
            if (offset > max || count > max - offset || count > (_bytes.Length - _position) / 2)
                ThrowInvalidStringSize();

            var data = Take(checked((int)count * 2), 2);
            var encoding = _littleEndian ? Encoding.Unicode : Encoding.BigEndianUnicode;
            var value = encoding.GetString(data);
            return value.EndsWith('\0') ? value[..^1] : value;

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowInvalidStringSize() => throw new FormatException("Invalid PAC NDR Unicode string size.");
        }

        internal IReadOnlyList<PacGroup> ReadGroups(uint pointer, uint declared)
        {
            if (pointer == 0)
                return [];

            var count = ReadArrayCount(declared, 8);
            var result = new PacGroup[count];
            for (var index = 0; index < result.Length; index++)
                result[index] = new PacGroup(UInt(), UInt());

            return Array.AsReadOnly(result);
        }

        internal IReadOnlyList<PacExtraSid> ReadExtraSids(uint pointer, uint declared)
        {
            if (pointer == 0)
                return [];

            var count = ReadArrayCount(declared, 8);
            var pointers = new uint[count];
            var attributes = new uint[count];
            for (var index = 0; index < pointers.Length; index++)
            {
                pointers[index] = UInt();
                attributes[index] = UInt();
            }

            var result = new PacExtraSid[count];
            for (var index = 0; index < result.Length; index++)
                result[index] = new PacExtraSid(ReadSid(pointers[index]), attributes[index]);

            return Array.AsReadOnly(result);
        }

        internal string ReadSid(uint pointer)
        {
            if (pointer == 0)
                return "S-1-0";

            var count = UInt();
            var fixedPart = Take(8, 1);
            if (count > 15 || fixedPart[1] != count)
                ThrowInvalidSidLength();

            ulong authority = 0;
            foreach (var value in fixedPart[2..])
                authority = (authority << 8) | value;

            var sid = new StringBuilder("S-1-");
            sid.Append(authority > uint.MaxValue ? "0x" + Convert.ToHexStringLower(fixedPart[2..]) : authority.ToString(CultureInfo.InvariantCulture));
            for (var index = 0; index < count; index++)
                sid.Append('-').Append(UInt().ToString(CultureInfo.InvariantCulture));

            return sid.ToString();

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowInvalidSidLength() => throw new FormatException("Invalid PAC NDR SID length.");
        }

        internal void Skip(int size) => Take(size, 1);

        internal uint ReadArrayCount(uint declared, int itemSize)
        {
            var count = UInt();
            if (count != declared || count > (_bytes.Length - _position) / itemSize)
                ThrowInvalidArraySize();

            return count;

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowInvalidArraySize() => throw new FormatException("Invalid PAC NDR array size.");
        }

        private ReadOnlySpan<byte> Take(int length, int alignment)
        {
            var aligned = (_position + alignment - 1) & ~(alignment - 1);
            if (aligned > _bytes.Length || length > _bytes.Length - aligned)
                ThrowTruncatedField();

            _position = aligned + length;
            return _bytes.Slice(aligned, length);

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowTruncatedField() => throw new FormatException("Truncated PAC NDR field.");
        }
    }
}

public sealed record VerifiedKerberosPac
{
    public PacLogonInfo Logon { get; init; }
    public PacClientInfo Client { get; init; }
    public PacUpnDnsInfo? UpnDns { get; init; }
    public IReadOnlyList<string> GroupSids { get; init; }

    public PacDelegationInfo? Delegation { get; init; }
    public PacDeviceInfo? Device { get; init; }
    public PacClaims? ClientClaims { get; init; }
    public PacClaims? DeviceClaims { get; init; }

    public VerifiedKerberosPac(PacLogonInfo logon, PacClientInfo client, PacUpnDnsInfo? upnDns, IReadOnlyList<string> groupSids)
    {
        Logon = logon;
        Client = client;
        UpnDns = upnDns;
        GroupSids = groupSids;
    }
}
