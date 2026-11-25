#nullable enable

using System;
using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.KeyUsage;

var service = new KerberosService(new Keytab());
var config = KerberosConfiguration.Parse("[libdefaults]\n default_realm = PORT.TEST");
using var client = KerberosClient.WithPassword("user", "PORT.TEST", "fixture", config);

var key = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1,
    Convert.FromHexString("14F9BDE6B50EC508201A97F74C4E5BD3"));
byte[] micPayload = Convert.FromHexString("DEADBEEF");
byte[] wrapPayload = Convert.FromHexString("01010000");
var mic = GssMicToken.Decode(Convert.FromHexString("040400FFFFFFFFFF00000000000000009649CA09D2F1BC51FF6E5CA3"), false);
var wrap = GssWrapToken.Decode(Convert.FromHexString("050400FF000C000000000000000000000101000079A033510B6F127212242B97"), false);

foreach (IGssMechanism mechanism in new IGssMechanism[]
    { new SpnegoMechanism(service), new SpnegoMechanism(client, "HTTP/host.port.test"), new ContextOnlyMechanism() })
{
    Throws<NotSupportedException>(() => mechanism.GetMic(micPayload));
    Throws<NotSupportedException>(() => mechanism.VerifyMic(micPayload, mic));
    Throws<NotSupportedException>(() => mechanism.Wrap(wrapPayload));
    Throws<NotSupportedException>(() => mechanism.Unwrap(wrap));
}

IGssMechanism integrity = new FixtureMechanism(key);
Bytes(mic.Encode(), integrity.GetMic(micPayload).Encode());
Bytes(wrap.Encode(), integrity.Wrap(wrapPayload).Encode());
Bytes(wrapPayload, integrity.Unwrap(wrap));
if (!integrity.VerifyMic(micPayload, mic) || integrity.VerifyMic(wrapPayload, mic))
    throw new InvalidOperationException("Unexpected external MIC verification result.");
Throws<KerberosException>(() => integrity.Unwrap(wrap with { Payload = micPayload }),
    error => error.Code == KerberosErrorCode.BadIntegrity);

IGssContextToken contextOnly = new ContextOnlyToken();
Throws<NotSupportedException>(() => contextOnly.Decode(ReadOnlyMemory<byte>.Empty));
IGssContextToken external = new ExternalToken([1]);
Bytes([2, 3], external.Decode(new byte[] { 2, 3 }).Encode());
Bytes([1], external.Encode());

IGssContextToken response = new SpnegoToken(new SpnegoResponseToken(SpnegoState.AcceptIncomplete, Spnego.KerberosOid));
byte[] encoded = response.Encode();
if (response.Decode(encoded) is not SpnegoToken { Response.State: SpnegoState.AcceptIncomplete } decoded)
    throw new InvalidOperationException("Unexpected SPNEGO context token format.");
Bytes(encoded, decoded.Encode());
Throws<AsnContentException>(() => response.Decode(encoded.AsMemory(0, 1)));

const string tokenIds = Spnego.KerberosApRequestTokenId + Spnego.KerberosApReplyTokenId + Spnego.KerberosErrorTokenId;
if (!string.Equals(tokenIds, "010002000300", StringComparison.Ordinal))
    throw new InvalidOperationException("Unexpected Kerberos mechanism token identifiers.");

CheckCryptoPrimitives();
return await CheckMetadataAndLogging(args[0]);

static void CheckCryptoPrimitives()
{
    IEncryptionType aes = KerberosCryptography.GetProfile(EncryptionType.Aes128CtsHmacSha256);
    byte[] aesKey = Convert.FromHexString("3705d96080c17728a0e800eab6e0d23c");
    Bytes(Convert.FromHexString("9d188616f63852fe86915bb840b4a886ff3e6bb0f819b49b893393d393854295"),
        KerberosCryptography.Sha2KdfBits(aes, aesKey, "prf"u8, "test"u8, 256));
    Bytes(Convert.FromHexString("f6ec194eaf8e9725"),
        KerberosCryptography.Sha2KdfBits(aes, aesKey, "prf"u8, "test"u8, 65));

    byte[] body = Convert.FromHexString("ef85fb890bb8472f4dab20394dca781d");
    byte[] tag = Convert.FromHexString("ad877eda39d50c870c0d5a0a8e48c718");
    Bytes(tag, KerberosCryptography.GetIntegrityHash(aes, aesKey, new byte[16], body, 2));
    if (!KerberosCryptography.VerifyRfc8009Integrity(aes, aesKey, [.. body, .. tag], 2) ||
        KerberosCryptography.VerifyRfc8009Integrity(aes, aesKey, [.. body, .. tag], 3))
        throw new InvalidOperationException("Unexpected RFC 8009 verification result.");

    IEncryptionType des = KerberosCryptography.GetProfile(EncryptionType.Des3CbcSha1);
    byte[] desKey = Convert.FromHexString("dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92");
    byte[] desTag = Convert.FromHexString("71a68cbe1b0b41fe14ce4e855e890b56095e0789");
    if (!KerberosCryptography.VerifyRfc3961Integrity(des, desKey, [0xff, .. desTag], "test"u8, 1) ||
        KerberosCryptography.VerifyRfc3961Integrity(des, desKey, desTag, "TEST"u8, 1))
        throw new InvalidOperationException("Unexpected RFC 3961 verification result.");

    if (!KerberosCryptography.TryParseSha2IterationParameters("00000002", out uint iterations) || iterations != 2 ||
        KerberosCryptography.TryParseSha2IterationParameters("invalid!", out iterations) || iterations != 32768)
        throw new InvalidOperationException("Unexpected RFC 8009 string-to-key parameters.");
}

static async Task<int> CheckMetadataAndLogging(string fixtures)
{
    const int lmOwf = PacNtlmSupplementalCredentialFlagIndex.LmOwf;
    const int ntOwf = PacNtlmSupplementalCredentialFlagIndex.NtOwf;
    string[] flagIndices =
    [
        FormattableString.Invariant($"NTLMSupCredLMOWF {lmOwf}"),
        FormattableString.Invariant($"NTLMSupCredNTOWF {ntOwf}")
    ];
    if (!flagIndices.SequenceEqual(File.ReadLines(Path.Combine(fixtures, "pac-ntlm-flag-indices.txt")),
            StringComparer.Ordinal))
        throw new InvalidOperationException("PAC NTLM supplemental credential flag indices differ from gokrb5.");

    var config = KerberosConfiguration.Parse("[libdefaults]\n default_realm = PORT.TEST");
    IKerberosAuthenticator authenticator = new KerberosBasicAuthenticator(
        "Basic invalid!", "HTTP/host.port.test", config, new KerberosService(new Keytab()));
    if (config.Defaults.DefaultRealm != "PORT.TEST" || authenticator.Mechanism != "Kerberos Basic")
        return 1;

    byte[] Fixture(string name) => Convert.FromHexString(File.ReadAllText(Path.Combine(fixtures, name + ".hex")).Trim());
    var keytab = Keytab.Decode(Fixture("pac-keytab"));
    var (serviceKey, _) = keytab.GetEncryptionKey(PrincipalName.Parse("sysHTTP").Name, "TEST.GOKRB5", 2,
        EncryptionType.Aes256CtsHmacSha1);
    var pac = KerberosPac.Decode(Fixture("pac"));
    PacBuffer clientBuffer = pac.Buffers.Single(buffer => buffer.Type == 10);
    var (type, data) = clientBuffer;
    var standaloneBuffer = new PacBuffer(type, data);
    ulong offset = clientBuffer.Offset;
    if (offset != 640 || data.Length != 28 || standaloneBuffer.Offset != 0 || standaloneBuffer != clientBuffer ||
        standaloneBuffer.GetHashCode() != clientBuffer.GetHashCode())
        return 1;

    var verified = pac.Verify(serviceKey);
    var (_, clientName) = verified.Client;
    if (clientName != "testuser1" || verified.Client.NameLength != 18 ||
        verified.UpnDns is not { UpnLength: 42, UpnOffset: 16, DnsDomainNameLength: 22, DnsDomainNameOffset: 64 } ||
        !new KerberosFlags(verified.Logon.UserFlags).IsSet(PacUserFlagIndex.ExtraSids))
        return 1;

    byte[] oddClient = [.. data.Span, 0xA5];
    BinaryPrimitives.WriteUInt16LittleEndian(oddClient.AsSpan(8), 19);
    byte[] logon = pac.Buffers.Single(buffer => buffer.Type == 1).Data.ToArray();
    BinaryPrimitives.WriteUInt32LittleEndian(logon.AsSpan(176), 0x89AB_CDEF);
    BinaryPrimitives.WriteUInt32LittleEndian(logon.AsSpan(180), 0x0123_4567);
    BinaryPrimitives.WriteUInt32LittleEndian(logon.AsSpan(212), 0xFEDC_BA97);
    var decoded = KerberosPac.DecodeLogonInfo(logon);
    if (KerberosPac.DecodeClientInfo(oddClient) is not { Name: "testuser1", NameLength: 19 } ||
        decoded.Reserved1 != (0x89AB_CDEFu, 0x0123_4567u) || decoded.Reserved3 != 0xFEDC_BA97u)
        return 1;

    try { await authenticator.AuthenticateAsync(); return 1; }
    catch (System.FormatException) { }
    var culture = (CultureInfo)CultureInfo.InvariantCulture.Clone();
    culture.NumberFormat.NumberDecimalSeparator = ",";
    CultureInfo.CurrentCulture = culture;
    using var clientLog = new StringWriter();
    using var serviceLog = new StringWriter();
    using var client = KerberosClient.WithPassword("fixture", "PORT.TEST", "fixture", config,
        new() { Logger = clientLog.Write });
    client.Log("client {0} {1:F1}", "fixture", 1.5);
    client.Log("line\n");
    new SpnegoMechanism(client, "HTTP/localhost").Log("ignored");
    var service = new KerberosService(new Keytab(), new() { Logger = serviceLog.Write });
    new SpnegoMechanism(service).Log("service {0}", 7);
    return config.Defaults.DefaultRealm == "PORT.TEST"
        && clientLog.ToString() == "client fixture 1.5\nline\n"
        && serviceLog.ToString() == "service 7\n"
        && KerberosHttp.UnauthorizedMessage == "Unauthorised.\n" ? 0 : 1;
}

static void Bytes(byte[] expected, byte[] actual)
{
    if (!expected.AsSpan().SequenceEqual(actual))
        throw new InvalidOperationException($"Expected {Convert.ToHexString(expected)}, got {Convert.ToHexString(actual)}.");
}

static void Throws<T>(Action operation, Func<T, bool>? matches = null) where T : Exception
{
    try { operation(); }
    catch (T error) when (matches is null || matches(error)) { return; }
    throw new InvalidOperationException($"Expected {typeof(T).Name}.");
}

class ContextOnlyMechanism : IGssMechanism
{
    public string Oid => Spnego.KerberosOid;
    public Task AcquireCredentialsAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task<GssInitiatorContext> InitSecurityContextAsync(CancellationToken cancellationToken)
        => throw new NotSupportedException();
    public GssContextResult AcceptSecurityContext(IGssContextToken token, IPAddress? clientAddress) => token.Verify();
}

sealed class FixtureMechanism(EncryptionKey key) : ContextOnlyMechanism, IGssMechanism
{
    public GssMicToken GetMic(ReadOnlySpan<byte> message) => GssMicToken.Create(message, key);
    public bool VerifyMic(ReadOnlySpan<byte> message, GssMicToken token)
        => token.Flags == GssTokenFlags.None && token.Verify(message, key, GSSAPI_INITIATOR_SIGN);
    public GssWrapToken Wrap(ReadOnlySpan<byte> message) => GssWrapToken.Create(message, key);

    public byte[] Unwrap(GssWrapToken token)
    {
        if (token.Flags != GssTokenFlags.None || token.RotationCount != 0)
            throw new NotSupportedException();
        if (!token.Verify(key, GSSAPI_INITIATOR_SEAL))
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "Invalid Wrap checksum.");
        return token.Payload;
    }
}

class ContextOnlyToken : IGssContextToken
{
    public virtual byte[] Encode() => [];
    public GssContextResult Verify(KerberosService? service, IPAddress? clientAddress) => new(GssStatus.ContinueNeeded);
}

sealed class ExternalToken(byte[] payload) : ContextOnlyToken, IGssContextToken
{
    public override byte[] Encode() => payload;
    public IGssContextToken Decode(ReadOnlyMemory<byte> encoding) => new ExternalToken(encoding.ToArray());
}
