using System.Collections.ObjectModel;
using System.Globalization;

namespace Smb.Kerberos;

public static class KerberosIana
{
    public const int PVNO = 5;

    public static class AddressType
    {
        public const int IPv4 = 2;
        public const int Directional = 3;
        public const int ChaosNet = 5;
        public const int XNS = 6;
        public const int ISO = 7;
        public const int DECNETPhaseIV = 12;
        public const int AppleTalkDDP = 16;
        public const int NetBios = 20;
        public const int IPv6 = 24;
    }

    public static class AuthorizationDataType
    {
        public const int ADIfRelevant = 1;
        public const int ADIntendedForServer = 2;
        public const int ADIntendedForApplicationClass = 3;
        public const int ADKDCIssued = 4;
        public const int ADAndOr = 5;
        public const int ADMandatoryTicketExtensions = 6;
        public const int ADInTicketExtensions = 7;
        public const int ADMandatoryForKDC = 8;
        public const int OSFDCE = 64;
        public const int SESAME = 65;
        public const int ADOSFDCEPKICertID = 66;
        public const int ADAuthenticationStrength = 70;
        public const int ADFXFastArmor = 71;
        public const int ADFXFastUsed = 72;
        public const int ADWin2KPAC = 128;
        public const int ADEtypeNegotiation = 129;
    }

    public static class ApplicationTag
    {
        public const int Ticket = 1;
        public const int Authenticator = 2;
        public const int EncTicketPart = 3;
        public const int ASREQ = 10;
        public const int TGSREQ = 12;
        public const int ASREP = 11;
        public const int TGSREP = 13;
        public const int APREQ = 14;
        public const int APREP = 15;
        public const int KRBSafe = 20;
        public const int KRBPriv = 21;
        public const int KRBCred = 22;
        public const int EncASRepPart = 25;
        public const int EncTGSRepPart = 26;
        public const int EncAPRepPart = 27;
        public const int EncKrbPrivPart = 28;
        public const int EncKrbCredPart = 29;
        public const int KRBError = 30;
    }

    public static class ChecksumType
    {
        public const int CRC32 = 1;
        public const int RSA_MD4 = 2;
        public const int RSA_MD4_DES = 3;
        public const int DES_MAC = 4;
        public const int DES_MAC_K = 5;
        public const int RSA_MD4_DES_K = 6;
        public const int RSA_MD5 = 7;
        public const int RSA_MD5_DES = 8;
        public const int RSA_MD5_DES3 = 9;
        public const int SHA1_ID10 = 10;
        public const int HMAC_SHA1_DES3_KD = 12;
        public const int HMAC_SHA1_DES3 = 13;
        public const int SHA1_ID14 = 14;
        public const int HMAC_SHA1_96_AES128 = 15;
        public const int HMAC_SHA1_96_AES256 = 16;
        public const int CMAC_CAMELLIA128 = 17;
        public const int CMAC_CAMELLIA256 = 18;
        public const int HMAC_SHA256_128_AES128 = 19;
        public const int HMAC_SHA384_192_AES256 = 20;
        public const int GSSAPI = 32771;
        public const uint KERB_CHECKSUM_HMAC_MD5_UNSIGNED = 4294967158;
        public const int KERB_CHECKSUM_HMAC_MD5 = -138;
    }

    public static class ErrorCode
    {
        public const int KDC_ERR_NONE = 0;
        public const int KDC_ERR_NAME_EXP = 1;
        public const int KDC_ERR_SERVICE_EXP = 2;
        public const int KDC_ERR_BAD_PVNO = 3;
        public const int KDC_ERR_C_OLD_MAST_KVNO = 4;
        public const int KDC_ERR_S_OLD_MAST_KVNO = 5;
        public const int KDC_ERR_C_PRINCIPAL_UNKNOWN = 6;
        public const int KDC_ERR_S_PRINCIPAL_UNKNOWN = 7;
        public const int KDC_ERR_PRINCIPAL_NOT_UNIQUE = 8;
        public const int KDC_ERR_NULL_KEY = 9;
        public const int KDC_ERR_CANNOT_POSTDATE = 10;
        public const int KDC_ERR_NEVER_VALID = 11;
        public const int KDC_ERR_POLICY = 12;
        public const int KDC_ERR_BADOPTION = 13;
        public const int KDC_ERR_ETYPE_NOSUPP = 14;
        public const int KDC_ERR_SUMTYPE_NOSUPP = 15;
        public const int KDC_ERR_PADATA_TYPE_NOSUPP = 16;
        public const int KDC_ERR_TRTYPE_NOSUPP = 17;
        public const int KDC_ERR_CLIENT_REVOKED = 18;
        public const int KDC_ERR_SERVICE_REVOKED = 19;
        public const int KDC_ERR_TGT_REVOKED = 20;
        public const int KDC_ERR_CLIENT_NOTYET = 21;
        public const int KDC_ERR_SERVICE_NOTYET = 22;
        public const int KDC_ERR_KEY_EXPIRED = 23;
        public const int KDC_ERR_PREAUTH_FAILED = 24;
        public const int KDC_ERR_PREAUTH_REQUIRED = 25;
        public const int KDC_ERR_SERVER_NOMATCH = 26;
        public const int KDC_ERR_MUST_USE_USER2USER = 27;
        public const int KDC_ERR_PATH_NOT_ACCEPTED = 28;
        public const int KDC_ERR_SVC_UNAVAILABLE = 29;
        public const int KRB_AP_ERR_BAD_INTEGRITY = 31;
        public const int KRB_AP_ERR_TKT_EXPIRED = 32;
        public const int KRB_AP_ERR_TKT_NYV = 33;
        public const int KRB_AP_ERR_REPEAT = 34;
        public const int KRB_AP_ERR_NOT_US = 35;
        public const int KRB_AP_ERR_BADMATCH = 36;
        public const int KRB_AP_ERR_SKEW = 37;
        public const int KRB_AP_ERR_BADADDR = 38;
        public const int KRB_AP_ERR_BADVERSION = 39;
        public const int KRB_AP_ERR_MSG_TYPE = 40;
        public const int KRB_AP_ERR_MODIFIED = 41;
        public const int KRB_AP_ERR_BADORDER = 42;
        public const int KRB_AP_ERR_BADKEYVER = 44;
        public const int KRB_AP_ERR_NOKEY = 45;
        public const int KRB_AP_ERR_MUT_FAIL = 46;
        public const int KRB_AP_ERR_BADDIRECTION = 47;
        public const int KRB_AP_ERR_METHOD = 48;
        public const int KRB_AP_ERR_BADSEQ = 49;
        public const int KRB_AP_ERR_INAPP_CKSUM = 50;
        public const int KRB_AP_PATH_NOT_ACCEPTED = 51;
        public const int KRB_ERR_RESPONSE_TOO_BIG = 52;
        public const int KRB_ERR_GENERIC = 60;
        public const int KRB_ERR_FIELD_TOOLONG = 61;
        public const int KDC_ERROR_CLIENT_NOT_TRUSTED = 62;
        public const int KDC_ERROR_KDC_NOT_TRUSTED = 63;
        public const int KDC_ERROR_INVALID_SIG = 64;
        public const int KDC_ERR_KEY_TOO_WEAK = 65;
        public const int KDC_ERR_CERTIFICATE_MISMATCH = 66;
        public const int KRB_AP_ERR_NO_TGT = 67;
        public const int KDC_ERR_WRONG_REALM = 68;
        public const int KRB_AP_ERR_USER_TO_USER_REQUIRED = 69;
        public const int KDC_ERR_CANT_VERIFY_CERTIFICATE = 70;
        public const int KDC_ERR_INVALID_CERTIFICATE = 71;
        public const int KDC_ERR_REVOKED_CERTIFICATE = 72;
        public const int KDC_ERR_REVOCATION_STATUS_UNKNOWN = 73;
        public const int KDC_ERR_REVOCATION_STATUS_UNAVAILABLE = 74;
        public const int KDC_ERR_CLIENT_NAME_MISMATCH = 75;
        public const int KDC_ERR_KDC_NAME_MISMATCH = 76;

        private static readonly IReadOnlyDictionary<int, string> Descriptions =
            new ReadOnlyDictionary<int, string>(new Dictionary<int, string>
            {
                [KDC_ERR_NONE] = "KDC_ERR_NONE No error",
                [KDC_ERR_NAME_EXP] = "KDC_ERR_NAME_EXP Client's entry in database has expired",
                [KDC_ERR_SERVICE_EXP] = "KDC_ERR_SERVICE_EXP Server's entry in database has expired",
                [KDC_ERR_BAD_PVNO] = "KDC_ERR_BAD_PVNO Requested protocol version number not supported",
                [KDC_ERR_C_OLD_MAST_KVNO] = "KDC_ERR_C_OLD_MAST_KVNO Client's key encrypted in old master key",
                [KDC_ERR_S_OLD_MAST_KVNO] = "KDC_ERR_S_OLD_MAST_KVNO Server's key encrypted in old master key",
                [KDC_ERR_C_PRINCIPAL_UNKNOWN] = "KDC_ERR_C_PRINCIPAL_UNKNOWN Client not found in Kerberos database",
                [KDC_ERR_S_PRINCIPAL_UNKNOWN] = "KDC_ERR_S_PRINCIPAL_UNKNOWN Server not found in Kerberos database",
                [KDC_ERR_PRINCIPAL_NOT_UNIQUE] = "KDC_ERR_PRINCIPAL_NOT_UNIQUE Multiple principal entries in database",
                [KDC_ERR_NULL_KEY] = "KDC_ERR_NULL_KEY The client or server has a null key",
                [KDC_ERR_CANNOT_POSTDATE] = "KDC_ERR_CANNOT_POSTDATE Ticket not eligible for postdating",
                [KDC_ERR_NEVER_VALID] = "KDC_ERR_NEVER_VALID Requested starttime is later than end time",
                [KDC_ERR_POLICY] = "KDC_ERR_POLICY KDC policy rejects request",
                [KDC_ERR_BADOPTION] = "KDC_ERR_BADOPTION KDC cannot accommodate requested option",
                [KDC_ERR_ETYPE_NOSUPP] = "KDC_ERR_ETYPE_NOSUPP KDC has no support for encryption type",
                [KDC_ERR_SUMTYPE_NOSUPP] = "KDC_ERR_SUMTYPE_NOSUPP KDC has no support for checksum type",
                [KDC_ERR_PADATA_TYPE_NOSUPP] = "KDC_ERR_PADATA_TYPE_NOSUPP KDC has no support for padata type",
                [KDC_ERR_TRTYPE_NOSUPP] = "KDC_ERR_TRTYPE_NOSUPP KDC has no support for transited type",
                [KDC_ERR_CLIENT_REVOKED] = "KDC_ERR_CLIENT_REVOKED Clients credentials have been revoked",
                [KDC_ERR_SERVICE_REVOKED] = "KDC_ERR_SERVICE_REVOKED Credentials for server have been revoked",
                [KDC_ERR_TGT_REVOKED] = "KDC_ERR_TGT_REVOKED TGT has been revoked",
                [KDC_ERR_CLIENT_NOTYET] = "KDC_ERR_CLIENT_NOTYET Client not yet valid; try again later",
                [KDC_ERR_SERVICE_NOTYET] = "KDC_ERR_SERVICE_NOTYET Server not yet valid; try again later",
                [KDC_ERR_KEY_EXPIRED] = "KDC_ERR_KEY_EXPIRED Password has expired; change password to reset",
                [KDC_ERR_PREAUTH_FAILED] = "KDC_ERR_PREAUTH_FAILED Pre-authentication information was invalid",
                [KDC_ERR_PREAUTH_REQUIRED] = "KDC_ERR_PREAUTH_REQUIRED Additional pre-authentication required",
                [KDC_ERR_SERVER_NOMATCH] = "KDC_ERR_SERVER_NOMATCH Requested server and ticket don't match",
                [KDC_ERR_MUST_USE_USER2USER] = "KDC_ERR_MUST_USE_USER2USER Server principal valid for  user2user only",
                [KDC_ERR_PATH_NOT_ACCEPTED] = "KDC_ERR_PATH_NOT_ACCEPTED KDC Policy rejects transited path",
                [KDC_ERR_SVC_UNAVAILABLE] = "KDC_ERR_SVC_UNAVAILABLE A service is not available",
                [KRB_AP_ERR_BAD_INTEGRITY] = "KRB_AP_ERR_BAD_INTEGRITY Integrity check on decrypted field failed",
                [KRB_AP_ERR_TKT_EXPIRED] = "KRB_AP_ERR_TKT_EXPIRED Ticket expired",
                [KRB_AP_ERR_TKT_NYV] = "KRB_AP_ERR_TKT_NYV Ticket not yet valid",
                [KRB_AP_ERR_REPEAT] = "KRB_AP_ERR_REPEAT Request is a replay",
                [KRB_AP_ERR_NOT_US] = "KRB_AP_ERR_NOT_US The ticket isn't for us",
                [KRB_AP_ERR_BADMATCH] = "KRB_AP_ERR_BADMATCH Ticket and authenticator don't match",
                [KRB_AP_ERR_SKEW] = "KRB_AP_ERR_SKEW Clock skew too great",
                [KRB_AP_ERR_BADADDR] = "KRB_AP_ERR_BADADDR Incorrect net address",
                [KRB_AP_ERR_BADVERSION] = "KRB_AP_ERR_BADVERSION Protocol version mismatch",
                [KRB_AP_ERR_MSG_TYPE] = "KRB_AP_ERR_MSG_TYPE Invalid msg type",
                [KRB_AP_ERR_MODIFIED] = "KRB_AP_ERR_MODIFIED Message stream modified",
                [KRB_AP_ERR_BADORDER] = "KRB_AP_ERR_BADORDER Message out of order",
                [KRB_AP_ERR_BADKEYVER] = "KRB_AP_ERR_BADKEYVER Specified version of key is not available",
                [KRB_AP_ERR_NOKEY] = "KRB_AP_ERR_NOKEY Service key not available",
                [KRB_AP_ERR_MUT_FAIL] = "KRB_AP_ERR_MUT_FAIL Mutual authentication failed",
                [KRB_AP_ERR_BADDIRECTION] = "KRB_AP_ERR_BADDIRECTION Incorrect message direction",
                [KRB_AP_ERR_METHOD] = "KRB_AP_ERR_METHOD Alternative authentication method required",
                [KRB_AP_ERR_BADSEQ] = "KRB_AP_ERR_BADSEQ Incorrect sequence number in message",
                [KRB_AP_ERR_INAPP_CKSUM] = "KRB_AP_ERR_INAPP_CKSUM Inappropriate type of checksum in message",
                [KRB_AP_PATH_NOT_ACCEPTED] = "KRB_AP_PATH_NOT_ACCEPTED Policy rejects transited path",
                [KRB_ERR_RESPONSE_TOO_BIG] = "KRB_ERR_RESPONSE_TOO_BIG Response too big for UDP; retry with TCP",
                [KRB_ERR_GENERIC] = "KRB_ERR_GENERIC Generic error (description in e-text)",
                [KRB_ERR_FIELD_TOOLONG] = "KRB_ERR_FIELD_TOOLONG Field is too long for this implementation",
                [KDC_ERROR_CLIENT_NOT_TRUSTED] = "KDC_ERROR_CLIENT_NOT_TRUSTED Reserved for PKINIT",
                [KDC_ERROR_KDC_NOT_TRUSTED] = "KDC_ERROR_KDC_NOT_TRUSTED Reserved for PKINIT",
                [KDC_ERROR_INVALID_SIG] = "KDC_ERROR_INVALID_SIG Reserved for PKINIT",
                [KDC_ERR_KEY_TOO_WEAK] = "KDC_ERR_KEY_TOO_WEAK Reserved for PKINIT",
                [KDC_ERR_CERTIFICATE_MISMATCH] = "KDC_ERR_CERTIFICATE_MISMATCH Reserved for PKINIT",
                [KRB_AP_ERR_NO_TGT] = "KRB_AP_ERR_NO_TGT No TGT available to validate USER-TO-USER",
                [KDC_ERR_WRONG_REALM] = "KDC_ERR_WRONG_REALM Reserved for future use",
                [KRB_AP_ERR_USER_TO_USER_REQUIRED] = "KRB_AP_ERR_USER_TO_USER_REQUIRED Ticket must be for USER-TO-USER",
                [KDC_ERR_CANT_VERIFY_CERTIFICATE] = "KDC_ERR_CANT_VERIFY_CERTIFICATE Reserved for PKINIT",
                [KDC_ERR_INVALID_CERTIFICATE] = "KDC_ERR_INVALID_CERTIFICATE Reserved for PKINIT",
                [KDC_ERR_REVOKED_CERTIFICATE] = "KDC_ERR_REVOKED_CERTIFICATE Reserved for PKINIT",
                [KDC_ERR_REVOCATION_STATUS_UNKNOWN] = "KDC_ERR_REVOCATION_STATUS_UNKNOWN Reserved for PKINIT",
                [KDC_ERR_REVOCATION_STATUS_UNAVAILABLE] = "KDC_ERR_REVOCATION_STATUS_UNAVAILABLE Reserved for PKINIT",
                [KDC_ERR_CLIENT_NAME_MISMATCH] = "KDC_ERR_CLIENT_NAME_MISMATCH Reserved for PKINIT",
                [KDC_ERR_KDC_NAME_MISMATCH] = "KDC_ERR_KDC_NAME_MISMATCH Reserved for PKINIT",
            });

        public static string Lookup(int code) => Descriptions.TryGetValue(code, out string? description)
            ? string.Create(CultureInfo.InvariantCulture, $"({code}) {description}")
            : string.Create(CultureInfo.InvariantCulture, $"Unknown ErrorCode {code}");
    }

    public static class EncryptionTypeId
    {
        public const int DES_CBC_CRC = 1;
        public const int DES_CBC_MD4 = 2;
        public const int DES_CBC_MD5 = 3;
        public const int DES_CBC_RAW = 4;
        public const int DES3_CBC_MD5 = 5;
        public const int DES3_CBC_RAW = 6;
        public const int DES3_CBC_SHA1 = 7;
        public const int DES_HMAC_SHA1 = 8;
        public const int DSAWITHSHA1_CMSOID = 9;
        public const int MD5WITHRSAENCRYPTION_CMSOID = 10;
        public const int SHA1WITHRSAENCRYPTION_CMSOID = 11;
        public const int RC2CBC_ENVOID = 12;
        public const int RSAENCRYPTION_ENVOID = 13;
        public const int RSAES_OAEP_ENV_OID = 14;
        public const int DES_EDE3_CBC_ENV_OID = 15;
        public const int DES3_CBC_SHA1_KD = 16;
        public const int AES128_CTS_HMAC_SHA1_96 = 17;
        public const int AES256_CTS_HMAC_SHA1_96 = 18;
        public const int AES128_CTS_HMAC_SHA256_128 = 19;
        public const int AES256_CTS_HMAC_SHA384_192 = 20;
        public const int RC4_HMAC = 23;
        public const int RC4_HMAC_EXP = 24;
        public const int CAMELLIA128_CTS_CMAC = 25;
        public const int CAMELLIA256_CTS_CMAC = 26;
        public const int SUBKEY_KEYMATERIAL = 65;

        public static IReadOnlyDictionary<string, int> ByName { get; } =
            new ReadOnlyDictionary<string, int>(new Dictionary<string, int>(StringComparer.Ordinal)
            {
                ["des-cbc-crc"] = DES_CBC_CRC,
                ["des-cbc-md4"] = DES_CBC_MD4,
                ["des-cbc-md5"] = DES_CBC_MD5,
                ["des-cbc-raw"] = DES_CBC_RAW,
                ["des3-cbc-md5"] = DES3_CBC_MD5,
                ["des3-cbc-raw"] = DES3_CBC_RAW,
                ["des3-cbc-sha1"] = DES3_CBC_SHA1,
                ["des3-hmac-sha1"] = DES_HMAC_SHA1,
                ["des3-cbc-sha1-kd"] = DES3_CBC_SHA1_KD,
                ["des-hmac-sha1"] = DES_HMAC_SHA1,
                ["dsaWithSHA1-CmsOID"] = DSAWITHSHA1_CMSOID,
                ["md5WithRSAEncryption-CmsOID"] = MD5WITHRSAENCRYPTION_CMSOID,
                ["sha1WithRSAEncryption-CmsOID"] = SHA1WITHRSAENCRYPTION_CMSOID,
                ["rc2CBC-EnvOID"] = RC2CBC_ENVOID,
                ["rsaEncryption-EnvOID"] = RSAENCRYPTION_ENVOID,
                ["rsaES-OAEP-ENV-OID"] = RSAES_OAEP_ENV_OID,
                ["des-ede3-cbc-Env-OID"] = DES_EDE3_CBC_ENV_OID,
                ["aes128-cts-hmac-sha1-96"] = AES128_CTS_HMAC_SHA1_96,
                ["aes128-cts"] = AES128_CTS_HMAC_SHA1_96,
                ["aes128-sha1"] = AES128_CTS_HMAC_SHA1_96,
                ["aes256-cts-hmac-sha1-96"] = AES256_CTS_HMAC_SHA1_96,
                ["aes256-cts"] = AES256_CTS_HMAC_SHA1_96,
                ["aes256-sha1"] = AES256_CTS_HMAC_SHA1_96,
                ["aes128-cts-hmac-sha256-128"] = AES128_CTS_HMAC_SHA256_128,
                ["aes128-sha2"] = AES128_CTS_HMAC_SHA256_128,
                ["aes256-cts-hmac-sha384-192"] = AES256_CTS_HMAC_SHA384_192,
                ["aes256-sha2"] = AES256_CTS_HMAC_SHA384_192,
                ["arcfour-hmac"] = RC4_HMAC,
                ["rc4-hmac"] = RC4_HMAC,
                ["arcfour-hmac-md5"] = RC4_HMAC,
                ["arcfour-hmac-exp"] = RC4_HMAC_EXP,
                ["rc4-hmac-exp"] = RC4_HMAC_EXP,
                ["arcfour-hmac-md5-exp"] = RC4_HMAC_EXP,
                ["camellia128-cts-cmac"] = CAMELLIA128_CTS_CMAC,
                ["camellia128-cts"] = CAMELLIA128_CTS_CMAC,
                ["camellia256-cts-cmac"] = CAMELLIA256_CTS_CMAC,
                ["camellia256-cts"] = CAMELLIA256_CTS_CMAC,
                ["subkey-keymaterial"] = SUBKEY_KEYMATERIAL,
            });

        public static int GetSupportedType(string name)
        {
            if (!ByName.TryGetValue(name, out int type))
                return 0;

            return type is AES128_CTS_HMAC_SHA1_96 or AES256_CTS_HMAC_SHA1_96 or
                AES128_CTS_HMAC_SHA256_128 or AES256_CTS_HMAC_SHA384_192 or DES3_CBC_SHA1_KD or RC4_HMAC
                ? type : 0;
        }
    }

    public static class FlagIndex
    {
        public const int Reserved = 0;
        public const int Forwardable = 1;
        public const int Forwarded = 2;
        public const int Proxiable = 3;
        public const int Proxy = 4;
        public const int AllowPostDate = 5;
        public const int MayPostDate = 5;
        public const int PostDated = 6;
        public const int Invalid = 7;
        public const int Renewable = 8;
        public const int Initial = 9;
        public const int PreAuthent = 10;
        public const int HWAuthent = 11;
        public const int OptHardwareAuth = 11;
        public const int RequestAnonymous = 12;
        public const int TransitedPolicyChecked = 12;
        public const int OKAsDelegate = 13;
        public const int CNameInAdditionalTicket = 14;
        public const int EncPARep = 15;
        public const int Canonicalize = 15;
        public const int DisableTransitedCheck = 26;
        public const int RenewableOK = 27;
        public const int EncTktInSkey = 28;
        public const int Renew = 30;
        public const int Validate = 31;
        public const int APOptionUseSessionKey = 1;
        public const int APOptionMutualRequired = 2;
    }

    public static class KeyUsage
    {
        public const int AS_REQ_PA_ENC_TIMESTAMP = 1;
        public const int KDC_REP_TICKET = 2;
        public const int AS_REP_ENCPART = 3;
        public const int TGS_REQ_KDC_REQ_BODY_AUTHDATA_SESSION_KEY = 4;
        public const int TGS_REQ_KDC_REQ_BODY_AUTHDATA_SUB_KEY = 5;
        public const int TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM = 6;
        public const int TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR = 7;
        public const int TGS_REP_ENCPART_SESSION_KEY = 8;
        public const int TGS_REP_ENCPART_AUTHENTICATOR_SUB_KEY = 9;
        public const int AP_REQ_AUTHENTICATOR_CHKSUM = 10;
        public const int AP_REQ_AUTHENTICATOR = 11;
        public const int AP_REP_ENCPART = 12;
        public const int KRB_PRIV_ENCPART = 13;
        public const int KRB_CRED_ENCPART = 14;
        public const int KRB_SAFE_CHKSUM = 15;
        public const int KERB_NON_KERB_SALT = 16;
        public const int KERB_NON_KERB_CKSUM_SALT = 17;
        public const int AD_KDC_ISSUED_CHKSUM = 19;
        public const int GSSAPI_ACCEPTOR_SEAL = 22;
        public const int GSSAPI_ACCEPTOR_SIGN = 23;
        public const int GSSAPI_INITIATOR_SEAL = 24;
        public const int GSSAPI_INITIATOR_SIGN = 25;
        public const int KEY_USAGE_FAST_REQ_CHKSUM = 50;
        public const int KEY_USAGE_FAST_ENC = 51;
        public const int KEY_USAGE_FAST_REP = 52;
        public const int KEY_USAGE_FAST_FINISHED = 53;
        public const int KEY_USAGE_ENC_CHALLENGE_CLIENT = 54;
        public const int KEY_USAGE_ENC_CHALLENGE_KDC = 55;
        public const int KEY_USAGE_AS_REQ = 56;
    }

    public static class MessageType
    {
        public const int KRB_AS_REQ = 10;
        public const int KRB_AS_REP = 11;
        public const int KRB_TGS_REQ = 12;
        public const int KRB_TGS_REP = 13;
        public const int KRB_AP_REQ = 14;
        public const int KRB_AP_REP = 15;
        public const int KRB_RESERVED16 = 16;
        public const int KRB_RESERVED17 = 17;
        public const int KRB_SAFE = 20;
        public const int KRB_PRIV = 21;
        public const int KRB_CRED = 22;
        public const int KRB_ERROR = 30;
    }

    public static class NameType
    {
        public const int KRB_NT_UNKNOWN = 0;
        public const int KRB_NT_PRINCIPAL = 1;
        public const int KRB_NT_SRV_INST = 2;
        public const int KRB_NT_SRV_HST = 3;
        public const int KRB_NT_SRV_XHST = 4;
        public const int KRB_NT_UID = 5;
        public const int KRB_NT_X500_PRINCIPAL = 6;
        public const int KRB_NT_SMTP_NAME = 7;
        public const int KRB_NT_ENTERPRISE = 10;
    }

    public static class PreauthenticationType
    {
        public const int PA_TGS_REQ = 1;
        public const int PA_ENC_TIMESTAMP = 2;
        public const int PA_PW_SALT = 3;
        public const int PA_ENC_UNIX_TIME = 5;
        public const int PA_SANDIA_SECUREID = 6;
        public const int PA_SESAME = 7;
        public const int PA_OSF_DCE = 8;
        public const int PA_CYBERSAFE_SECUREID = 9;
        public const int PA_AFS3_SALT = 10;
        public const int PA_ETYPE_INFO = 11;
        public const int PA_SAM_CHALLENGE = 12;
        public const int PA_SAM_RESPONSE = 13;
        public const int PA_PK_AS_REQ_OLD = 14;
        public const int PA_PK_AS_REP_OLD = 15;
        public const int PA_PK_AS_REQ = 16;
        public const int PA_PK_AS_REP = 17;
        public const int PA_PK_OCSP_RESPONSE = 18;
        public const int PA_ETYPE_INFO2 = 19;
        public const int PA_USE_SPECIFIED_KVNO = 20;
        public const int PA_SVR_REFERRAL_INFO = 20;
        public const int PA_SAM_REDIRECT = 21;
        public const int PA_GET_FROM_TYPED_DATA = 22;
        public const int TD_PADATA = 22;
        public const int PA_SAM_ETYPE_INFO = 23;
        public const int PA_ALT_PRINC = 24;
        public const int PA_SERVER_REFERRAL = 25;
        public const int PA_SAM_CHALLENGE2 = 30;
        public const int PA_SAM_RESPONSE2 = 31;
        public const int PA_EXTRA_TGT = 41;
        public const int TD_PKINIT_CMS_CERTIFICATES = 101;
        public const int TD_KRB_PRINCIPAL = 102;
        public const int TD_KRB_REALM = 103;
        public const int TD_TRUSTED_CERTIFIERS = 104;
        public const int TD_CERTIFICATE_INDEX = 105;
        public const int TD_APP_DEFINED_ERROR = 106;
        public const int TD_REQ_NONCE = 107;
        public const int TD_REQ_SEQ = 108;
        public const int TD_DH_PARAMETERS = 109;
        public const int TD_CMS_DIGEST_ALGORITHMS = 111;
        public const int TD_CERT_DIGEST_ALGORITHMS = 112;
        public const int PA_PAC_REQUEST = 128;
        public const int PA_FOR_USER = 129;
        public const int PA_FOR_X509_USER = 130;
        public const int PA_FOR_CHECK_DUPS = 131;
        public const int PA_AS_CHECKSUM = 132;
        public const int PA_FX_COOKIE = 133;
        public const int PA_AUTHENTICATION_SET = 134;
        public const int PA_AUTH_SET_SELECTED = 135;
        public const int PA_FX_FAST = 136;
        public const int PA_FX_ERROR = 137;
        public const int PA_ENCRYPTED_CHALLENGE = 138;
        public const int PA_OTP_CHALLENGE = 141;
        public const int PA_OTP_REQUEST = 142;
        public const int PA_OTP_CONFIRM = 143;
        public const int PA_OTP_PIN_CHANGE = 144;
        public const int PA_EPAK_AS_REQ = 145;
        public const int PA_EPAK_AS_REP = 146;
        public const int PA_PKINIT_KX = 147;
        public const int PA_PKU2U_NAME = 148;
        public const int PA_REQ_ENC_PA_REP = 149;
        public const int PA_AS_FRESHNESS = 150;
        public const int PA_SUPPORTED_ETYPES = 165;
        public const int PA_EXTENDED_ERROR = 166;
    }

    public static class TransitedType
    {
        public const int DOMAIN_X500_COMPRESS = 1;
    }
}
