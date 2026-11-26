using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Globalization;
using System.Text;

namespace Smb.Kerberos;

public sealed record PacBuffer(uint Type, ReadOnlyMemory<byte> Data)
{
    /// <summary>Gets the encoded byte offset from the beginning of the PAC. A manually constructed buffer defaults to zero.</summary>
    public ulong Offset { get; internal init; }

    // Preserve value equality for callers that construct a buffer from its type and data.
    public bool Equals(PacBuffer? other) => other is not null && Type == other.Type && Data.Equals(other.Data);
    public override int GetHashCode() => HashCode.Combine(Type, Data);
}

public sealed record PacClientInfo(long FileTime, string Name)
{
    /// <summary>Gets the encoded client name length in bytes.</summary>
    public ushort NameLength { get; init; }
}

public sealed record PacUpnDnsInfo(string Upn, string DnsDomain, uint Flags)
{
    /// <summary>Gets the encoded UPN length in bytes.</summary>
    public ushort UpnLength { get; init; }

    /// <summary>Gets the byte offset of the UPN from the start of this PAC buffer.</summary>
    public ushort UpnOffset { get; init; }

    /// <summary>Gets the encoded DNS domain name length in bytes.</summary>
    public ushort DnsDomainNameLength { get; init; }

    /// <summary>Gets the byte offset of the DNS domain name from the start of this PAC buffer.</summary>
    public ushort DnsDomainNameOffset { get; init; }
}

public sealed record PacSignatureData(uint SignatureType, ReadOnlyMemory<byte> Signature, ushort RodcIdentifier,
    ReadOnlyMemory<byte> ZeroedBuffer);
public sealed record PacGroup(uint RelativeId, uint Attributes);
public sealed record PacExtraSid(string Sid, uint Attributes);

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

public sealed record PacLogonInfo(
    long LogOnTime, long LogOffTime, long KickOffTime, long PasswordLastSet, long PasswordCanChange,
    long PasswordMustChange, string EffectiveName, string FullName, string LogonScript, string ProfilePath,
    string HomeDirectory, string HomeDirectoryDrive, ushort LogonCount, ushort BadPasswordCount, uint UserId,
    uint PrimaryGroupId, uint UserFlags, string LogonServer, string LogonDomainName, string LogonDomainSid,
    uint UserAccountControl, uint SubAuthStatus, long LastSuccessfulLogon, long LastFailedLogon,
    uint FailedLogonCount, IReadOnlyList<PacGroup> Groups, IReadOnlyList<PacExtraSid> ExtraSids,
    string ResourceGroupDomainSid, IReadOnlyList<PacGroup> ResourceGroups)
{
    /// <summary>Gets the two reserved 32-bit words that follow the logon domain SID pointer.</summary>
    public (uint First, uint Second) Reserved1 { get; init; }

    /// <summary>Gets the reserved 32-bit word that follows the failed logon count.</summary>
    public uint Reserved3 { get; init; }

    public IReadOnlyList<string> GetGroupSids()
    {
        List<string> result = Groups.Select(group => FormatGroup(LogonDomainSid, group.RelativeId)).ToList();
        var seen = new HashSet<string>(result, StringComparer.Ordinal);
        foreach (PacExtraSid extra in ExtraSids)
            if (seen.Add(extra.Sid))
                result.Add(extra.Sid);
        foreach (PacGroup resource in ResourceGroups)
        {
            string sid = FormatGroup(ResourceGroupDomainSid, resource.RelativeId);
            if (seen.Add(sid))
                result.Add(sid);
        }
        return result.AsReadOnly();
    }

    private static string FormatGroup(string domain, uint relativeId)
        => string.Concat(domain, "-", relativeId.ToString(CultureInfo.InvariantCulture));
}

public sealed partial class KerberosPac
{
    private readonly byte[] encoded;
    public uint Version { get; }
    public IReadOnlyList<PacBuffer> Buffers { get; }

    /// <summary>Gets the complete original PAC encoding copied by <see cref="Decode"/>, including padding and bytes outside the listed buffers.</summary>
    public ReadOnlyMemory<byte> Data => encoded;

    private KerberosPac(byte[] encoded, uint version, PacBuffer[] buffers)
    {
        this.encoded = encoded;
        Version = version;
        Buffers = Array.AsReadOnly(buffers);
    }

    public static KerberosPac Decode(ReadOnlyMemory<byte> encoding)
    {
        if (encoding.Length < 8)
            throw new FormatException("Truncated PAC header.");
        byte[] bytes = encoding.ToArray();
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        uint version = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4));
        if (count > (bytes.Length - 8) / 16)
            throw new FormatException("Truncated PAC buffer directory.");
        var buffers = new PacBuffer[count];
        for (int index = 0; index < buffers.Length; index++)
        {
            ReadOnlySpan<byte> entry = bytes.AsSpan(8 + 16 * index, 16);
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(entry);
            uint size = BinaryPrimitives.ReadUInt32LittleEndian(entry[4..]);
            ulong offset = BinaryPrimitives.ReadUInt64LittleEndian(entry[8..]);
            if (offset > (uint)bytes.Length || size > (uint)bytes.Length - offset)
                throw new FormatException("A PAC buffer exceeds the encoded PAC.");
            buffers[index] = new(type, bytes.AsMemory((int)offset, (int)size)) { Offset = offset };
        }
        return new(bytes, version, buffers);
    }

    public VerifiedKerberosPac Verify(EncryptionKey serviceKey, Action<string>? logger = null)
        => VerifyWithChecksumInput(serviceKey, logger).Pac;

    /// <summary>Verifies the decoded PAC and returns the read-only input used to verify its service checksum.</summary>
    /// <remarks>
    /// The checksum input is a separate copy of the complete encoding passed to <see cref="Decode"/>.
    /// Only the signature bytes of the first server and KDC checksum buffers are cleared.
    /// The checksum input is returned only after successful verification.
    /// </remarks>
    public (VerifiedKerberosPac Pac, ReadOnlyMemory<byte> ChecksumInput) VerifyWithChecksumInput(
        EncryptionKey serviceKey, Action<string>? logger = null)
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
        byte[] zeroed = encoded.ToArray();
        foreach (PacBuffer buffer in Buffers)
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
                    try { delegation = DecodeDelegationInfo(buffer.Data.Span); }
                    catch (FormatException ex) { logger?.Invoke(ex.Message); }
                    break;
                case 12 when upn is null:
                    try { upn = DecodeUpnDnsInfo(buffer.Data.Span); }
                    catch (FormatException ex) { logger?.Invoke(ex.Message); }
                    break;
                case 13 when clientClaims is null && !buffer.Data.IsEmpty:
                    try { clientClaims = DecodeClaims(buffer.Data.Span); }
                    catch (FormatException ex) { logger?.Invoke(ex.Message); }
                    break;
                case 14 when device is null:
                    try { device = DecodeDeviceInfo(buffer.Data.Span); }
                    catch (FormatException ex) { logger?.Invoke(ex.Message); }
                    break;
                case 15 when deviceClaims is null:
                    try { deviceClaims = DecodeClaims(buffer.Data.Span); }
                    catch (FormatException ex) { logger?.Invoke(ex.Message); }
                    break;
            }
        }

        if (logon is null || server is null || kdc is null || client is null)
            throw new FormatException("The PAC lacks its required logon, signature, or client information.");
        if (!KerberosCryptography.VerifyChecksum(zeroed, serviceKey, 17, server))
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "PAC service checksum verification failed.");
        return (new(logon, client, upn, logon.GetGroupSids())
        {
            Delegation = delegation, Device = device, ClientClaims = clientClaims, DeviceClaims = deviceClaims
        }, zeroed);
    }

    internal static VerifiedKerberosPac? FindAndVerify(
        IReadOnlyList<AuthorizationData> data, EncryptionKey serviceKey, Action<string>? logger)
    {
        foreach (AuthorizationData entry in data)
        {
            if (entry.Type != 1)
                continue;
            IReadOnlyList<AuthorizationData> content;
            try { content = AuthorizationData.Decode(entry.Data); }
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

    public static PacLogonInfo DecodeLogonInfo(ReadOnlySpan<byte> encoding)
    {
        var ndr = new PacNdrReader(encoding);
        long logon = ndr.FileTime();
        long logoff = ndr.FileTime();
        long kickoff = ndr.FileTime();
        long passwordSet = ndr.FileTime();
        long passwordCan = ndr.FileTime();
        long passwordMust = ndr.FileTime();
        Span<uint> namePointers = stackalloc uint[6];
        for (int i = 0; i < namePointers.Length; i++)
            namePointers[i] = ndr.StringPointer();
        ushort logonCount = ndr.UShort();
        ushort badPasswordCount = ndr.UShort();
        uint userId = ndr.UInt();
        uint primaryGroupId = ndr.UInt();
        uint groupCount = ndr.UInt();
        uint groupsPointer = ndr.UInt();
        uint userFlags = ndr.UInt();
        ndr.Skip(16);
        uint serverPointer = ndr.StringPointer();
        uint domainPointer = ndr.StringPointer();
        uint domainSidPointer = ndr.UInt();
        (uint First, uint Second) reserved1 = (ndr.UInt(), ndr.UInt());
        uint userAccountControl = ndr.UInt();
        uint subAuthenticationStatus = ndr.UInt();
        long lastSuccessful = ndr.FileTime();
        long lastFailed = ndr.FileTime();
        uint failedLogonCount = ndr.UInt();
        uint reserved3 = ndr.UInt();
        uint extraSidCount = ndr.UInt();
        uint extraSidPointer = ndr.UInt();
        uint resourceSidPointer = ndr.UInt();
        uint resourceGroupCount = ndr.UInt();
        uint resourceGroupPointer = ndr.UInt();

        var names = new string[namePointers.Length];
        for (int i = 0; i < names.Length; i++)
            names[i] = ndr.ReadString(namePointers[i]);
        IReadOnlyList<PacGroup> groups = ndr.ReadGroups(groupsPointer, groupCount);
        string server = ndr.ReadString(serverPointer);
        string domain = ndr.ReadString(domainPointer);
        string domainSid = ndr.ReadSid(domainSidPointer);
        IReadOnlyList<PacExtraSid> extra = ndr.ReadExtraSids(extraSidPointer, extraSidCount);
        string resourceSid = ndr.ReadSid(resourceSidPointer);
        IReadOnlyList<PacGroup> resource = ndr.ReadGroups(resourceGroupPointer, resourceGroupCount);

        return new(logon, logoff, kickoff, passwordSet, passwordCan, passwordMust,
            names[0], names[1], names[2], names[3], names[4], names[5], logonCount, badPasswordCount,
            userId, primaryGroupId, userFlags, server, domain, domainSid,
            userAccountControl, subAuthenticationStatus, lastSuccessful, lastFailed, failedLogonCount,
            groups, extra, resourceSid, resource)
        {
            Reserved1 = reserved1, Reserved3 = reserved3
        };
    }

    public static PacClientInfo DecodeClientInfo(ReadOnlySpan<byte> data)
    {
        if (data.Length < 10)
            throw new FormatException("Truncated PAC client information.");
        long fileTime = BinaryPrimitives.ReadInt64LittleEndian(data);
        ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(data[8..]);
        return new(fileTime, DecodeUnicode(data, 10, nameLength)) { NameLength = nameLength };
    }

    public static PacUpnDnsInfo DecodeUpnDnsInfo(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12)
            throw new FormatException("Truncated PAC UPN and DNS information.");
        ushort upnLength = BinaryPrimitives.ReadUInt16LittleEndian(data);
        ushort upnOffset = BinaryPrimitives.ReadUInt16LittleEndian(data[2..]);
        ushort dnsLength = BinaryPrimitives.ReadUInt16LittleEndian(data[4..]);
        ushort dnsOffset = BinaryPrimitives.ReadUInt16LittleEndian(data[6..]);
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(data[8..]);
        return new(DecodeUnicode(data, upnOffset, upnLength), DecodeUnicode(data, dnsOffset, dnsLength), flags)
        {
            UpnLength = upnLength, UpnOffset = upnOffset,
            DnsDomainNameLength = dnsLength, DnsDomainNameOffset = dnsOffset
        };
    }

    public static PacSignatureData DecodeSignatureData(ReadOnlySpan<byte> data)
    {
        uint type = ReadSignatureType(data);
        int size = type switch
        {
            KerberosIana.ChecksumType.KERB_CHECKSUM_HMAC_MD5_UNSIGNED => 16,
            KerberosIana.ChecksumType.HMAC_SHA1_96_AES128 or KerberosIana.ChecksumType.HMAC_SHA1_96_AES256 => 12,
            _ => 0
        };
        byte[] zeroed = data.ToArray();
        byte[] signature = CopyAndZeroSignature(zeroed, size);
        int rodcOffset = sizeof(uint) + size;
        ushort rodc = data.Length - rodcOffset >= sizeof(ushort)
            ? BinaryPrimitives.ReadUInt16LittleEndian(data[rodcOffset..]) : (ushort)0;
        return new(type, signature, rodc, zeroed);
    }

    private static string DecodeUnicode(ReadOnlySpan<byte> data, int offset, int size)
    {
        if (offset > data.Length || size > data.Length - offset)
            throw new FormatException("A PAC Unicode value exceeds its data buffer.");
        return Encoding.Unicode.GetString(data.Slice(offset, size & ~1));
    }

    private static KerberosChecksum ZeroSignature(Span<byte> buffer)
    {
        int type = unchecked((int)ReadSignatureType(buffer));
        int size = KerberosCryptography.GetChecksumProfile(type).ChecksumSize;
        return new(type, CopyAndZeroSignature(buffer, size));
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
        Span<byte> signature = buffer.Slice(sizeof(uint), size);
        byte[] value = signature.ToArray();
        signature.Clear();
        return value;
    }

    private ref struct PacNdrReader
    {
        private readonly ReadOnlySpan<byte> bytes;
        private readonly bool littleEndian;
        private int position;

        internal PacNdrReader(ReadOnlySpan<byte> bytes)
        {
            this.bytes = bytes;
            if (bytes.Length < 20 || bytes[0] != 1 || (bytes[1] >> 4) > 1)
                throw new FormatException("Invalid PAC NDR header.");
            littleEndian = (bytes[1] >> 4) == 1;
            position = 2;
            if (UShort() != 8)
                throw new FormatException("Invalid PAC NDR header length.");
            position = 8;
            uint objectLength = UInt();
            if (objectLength % 8 != 0 || objectLength > bytes.Length - 16)
                throw new FormatException("Invalid PAC NDR object length.");
            position = 20;
        }

        internal uint UInt()
        {
            ReadOnlySpan<byte> input = Take(4, 4);
            return littleEndian ? BinaryPrimitives.ReadUInt32LittleEndian(input) : BinaryPrimitives.ReadUInt32BigEndian(input);
        }

        internal byte Byte() => Take(1, 1)[0];

        internal ulong ULong()
        {
            ReadOnlySpan<byte> input = Take(8, 8);
            return littleEndian ? BinaryPrimitives.ReadUInt64LittleEndian(input) : BinaryPrimitives.ReadUInt64BigEndian(input);
        }

        internal ReadOnlySpan<byte> ReadBytes(uint pointer, uint length)
            => pointer == 0 ? [] : Take((int)ReadArrayCount(length, 1), 1);

        internal ushort UShort()
        {
            ReadOnlySpan<byte> input = Take(2, 2);
            return littleEndian ? BinaryPrimitives.ReadUInt16LittleEndian(input) : BinaryPrimitives.ReadUInt16BigEndian(input);
        }

        internal long FileTime()
        {
            uint low = UInt();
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
            uint max = UInt();
            uint offset = UInt();
            uint count = UInt();
            if (offset > max || count > max - offset || count > (bytes.Length - position) / 2)
                throw new FormatException("Invalid PAC NDR Unicode string size.");
            ReadOnlySpan<byte> data = Take(checked((int)count * 2), 2);
            Encoding encoding = littleEndian ? Encoding.Unicode : Encoding.BigEndianUnicode;
            string value = encoding.GetString(data);
            return value.EndsWith('\0') ? value[..^1] : value;
        }

        internal IReadOnlyList<PacGroup> ReadGroups(uint pointer, uint declared)
        {
            if (pointer == 0)
                return [];
            uint count = ReadArrayCount(declared, 8);
            var result = new PacGroup[count];
            for (int index = 0; index < result.Length; index++)
                result[index] = new(UInt(), UInt());
            return Array.AsReadOnly(result);
        }

        internal IReadOnlyList<PacExtraSid> ReadExtraSids(uint pointer, uint declared)
        {
            if (pointer == 0)
                return [];
            uint count = ReadArrayCount(declared, 8);
            var pointers = new uint[count];
            var attributes = new uint[count];
            for (int index = 0; index < pointers.Length; index++)
            {
                pointers[index] = UInt();
                attributes[index] = UInt();
            }
            var result = new PacExtraSid[count];
            for (int index = 0; index < result.Length; index++)
                result[index] = new(ReadSid(pointers[index]), attributes[index]);
            return Array.AsReadOnly(result);
        }

        internal string ReadSid(uint pointer)
        {
            if (pointer == 0)
                return "S-1-0";
            uint count = UInt();
            ReadOnlySpan<byte> fixedPart = Take(8, 1);
            if (count > 15 || fixedPart[1] != count)
                throw new FormatException("Invalid PAC NDR SID length.");
            ulong authority = 0;
            foreach (byte value in fixedPart[2..])
                authority = (authority << 8) | value;
            var sid = new StringBuilder("S-1-");
            sid.Append(authority > uint.MaxValue
                ? "0x" + Convert.ToHexStringLower(fixedPart[2..]) : authority.ToString(CultureInfo.InvariantCulture));
            for (int index = 0; index < count; index++)
                sid.Append('-').Append(UInt().ToString(CultureInfo.InvariantCulture));
            return sid.ToString();
        }

        internal void Skip(int size) => Take(size, 1);

        internal uint ReadArrayCount(uint declared, int itemSize)
        {
            uint count = UInt();
            if (count != declared || count > (bytes.Length - position) / itemSize)
                throw new FormatException("Invalid PAC NDR array size.");
            return count;
        }

        private ReadOnlySpan<byte> Take(int length, int alignment)
        {
            int aligned = (position + alignment - 1) & ~(alignment - 1);
            if (aligned > bytes.Length || length > bytes.Length - aligned)
                throw new FormatException("Truncated PAC NDR field.");
            position = aligned + length;
            return bytes.Slice(aligned, length);
        }
    }
}

public sealed record VerifiedKerberosPac(PacLogonInfo Logon, PacClientInfo Client, PacUpnDnsInfo? UpnDns, IReadOnlyList<string> GroupSids)
{
    public PacDelegationInfo? Delegation { get; init; }
    public PacDeviceInfo? Device { get; init; }
    public PacClaims? ClientClaims { get; init; }
    public PacClaims? DeviceClaims { get; init; }
}
