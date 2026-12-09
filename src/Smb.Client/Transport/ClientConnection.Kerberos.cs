using System.Formats.Asn1;
using System.Security.Cryptography;
using Smb.Cryptography;
using Smb.Kerberos;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal sealed partial class ClientConnection
{
    internal async Task EstablishKerberosAsync(Negotiator negotiator, KerberosClient client, string host, OperationCancellation cancellation, Negotiator? configuredNegotiator)
    {
        var preauth = await NegotiateAsync(negotiator, cancellation, configuredNegotiator).ConfigureAwait(false);
        KerberosClientContext context;

        try
        {
            context = await client.CreateSpnegoTokenAsync($"cifs/{host.TrimEnd('.').ToLowerInvariant()}",
                GssContextFlags.Mutual | GssContextFlags.Integrity | GssContextFlags.Confidentiality,
                cancellationToken: cancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (cancellation.Token.IsCancellationRequested)
        {
            throw cancellation.CreateException(error);
        }

        try
        {
            var setup = CreateSetup(context.Token);
            var response = await ExchangeAsync(CmdSessionSetup, setup, cancellation, requestCredits: _credits.InitialSessionSetupRequest()).ConfigureAwait(false);
            var final = ClientResponseWire.DecodeSessionSetup(response.Accept(CmdSessionSetup));
            SessionId = response.Header.SessionId;

            var continuing = response.Header.Status == StatusMoreProcessingRequired;
            var (sessionKey, continuation) = VerifyKerberosReply(context, final.Token, continuing);

            try
            {
                if (continuation is not null)
                {
                    if (Parameters.UsePreauthentication)
                    {
                        SmbPreauthentication.Update(preauth, setup);
                        SmbPreauthentication.Update(preauth, response.Packet.Span);
                    }

                    setup = CreateSetup(continuation);
                    response = await ExchangeAsync(CmdSessionSetup, setup, cancellation).ConfigureAwait(false);
                    final = ClientResponseWire.DecodeSessionSetup(response.Accept(CmdSessionSetup));
                    if (response.Header.Status != StatusSuccess || response.Header.SessionId != SessionId)
                        throw new SmbInvalidResponseException("Invalid final Kerberos session setup response.");

                    if (!final.Token.IsEmpty && DecodeKerberosResponse(final.Token) is not { State: null or Authentication.SpnegoState.AcceptCompleted, Mechanism: null, Token: null, MechanismListMic: null })
                        throw new SmbInvalidResponseException("Invalid final Kerberos SPNEGO token.");
                }

                _sessionFlags = final.Flags;
                if ((_sessionFlags & (SessionFlagIsGuest | SessionFlagIsNull)) != 0)
                    throw new SmbInvalidResponseException("Expected an authenticated Kerberos session.");
                if (Parameters.UsePreauthentication)
                    SmbPreauthentication.Update(preauth, setup);

                CreateSecurity(sessionKey, preauth);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sessionKey);
            }

            if ((Parameters.RequireSigning || Parameters.Dialect == SmbDialect.Smb311) && (response.Header.Flags & FlagSigned) == 0)
                throw new SmbInvalidResponseException("Expected a signed session setup response.");

            VerifySetupSignature(response);
            CompleteHandshake();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(context.SessionKey.Value);
        }
    }

    internal static (byte[] SessionKey, byte[]? Continuation) VerifyKerberosReply(KerberosClientContext context, ReadOnlyMemory<byte> token, bool continuing)
    {
        try
        {
            var response = DecodeKerberosResponse(token);
            var expectedState = continuing
                ? response.State is Authentication.SpnegoState.RequestMic or Authentication.SpnegoState.AcceptIncomplete
                : response.State is null or Authentication.SpnegoState.AcceptCompleted;
            if (!expectedState || response.Mechanism is not (null or Spnego.KerberosOid) || response.Token is null)
                throw new SmbInvalidResponseException("Expected a Kerberos SPNEGO response with an AP-REP.");

            var reply = KerberosMechanismToken.Decode(response.Token).Reply;
            if (reply is null || reply.Version != KerberosIana.PVNO || reply.EncryptedPart.Type != context.SessionKey.Type)
                throw new SmbInvalidResponseException("Invalid Kerberos AP-REP.");

            var part = DecryptReplyPart(reply, context.SessionKey);
            try
            {
                if (part.ClientTime.ToUnixTimeSeconds() != context.Authenticator.Time.ToUnixTimeSeconds() || part.ClientMicroseconds != context.Authenticator.Microseconds)
                    throw new SmbInvalidResponseException("Kerberos AP-REP does not match the request authenticator.");

                var key = part.Subkey ?? context.SessionKey;
                if (key.Value.Length != KerberosCryptography.GetProfile(key.Type).KeySize)
                    throw new SmbInvalidResponseException("Invalid Kerberos context key length.");

                var continuation = ProcessMechanismListMic(response, context.Authenticator, part, key, continuing);
                var sessionKey = new byte[16];
                key.Value.AsSpan(0, Math.Min(sessionKey.Length, key.Value.Length)).CopyTo(sessionKey);
                return (sessionKey, continuation);
            }
            finally
            {
                if (part.Subkey is not null)
                    CryptographicOperations.ZeroMemory(part.Subkey.Value);
            }
        }
        catch (Exception error) when (error is AsnContentException or KerberosException or OverflowException or CryptographicException or FormatException)
        {
            throw new SmbInvalidResponseException("Invalid Kerberos session setup reply.", error);
        }
    }

    private static Authentication.SpnegoResponse DecodeKerberosResponse(ReadOnlyMemory<byte> token)
    {
        try
        {
            return Authentication.SpnegoToken.DecodeNegTokenResp(token);
        }
        catch (Authentication.AuthenticationException error)
        {
            throw new SmbInvalidResponseException("Invalid Kerberos SPNEGO response.", error);
        }
    }

    private static ApplicationReplyPart DecryptReplyPart(ApplicationReply reply, EncryptionKey ticketKey)
    {
        var plain = KerberosCryptography.Decrypt(reply.EncryptedPart, ticketKey, KerberosIana.KeyUsage.AP_REP_ENCPART);
        try
        {
            return ApplicationReplyPart.Decode(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static byte[]? ProcessMechanismListMic(Authentication.SpnegoResponse response, KerberosAuthenticator authenticator, ApplicationReplyPart part, EncryptionKey key, bool continuing)
    {
        if (response.MechanismListMic is null)
        {
            if (continuing)
                throw new SmbInvalidResponseException("Missing Kerberos mechanism list MIC.");

            return null;
        }

        // DER MechTypeList containing the sole mechanism offered by CreateSpnegoTokenAsync.
        ReadOnlySpan<byte> mechanisms = [0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];
        if (key.Type is EncryptionType.Des3CbcSha1 or EncryptionType.Rc4Hmac)
            throw new SmbInvalidResponseException("The Kerberos mechanism list MIC exchange requires an AES context key.");

        var flags = part.Subkey is null ? GssTokenFlags.None : GssTokenFlags.AcceptorSubkey;
        var mic = GssMicToken.Decode(response.MechanismListMic, expectFromAcceptor: true);
        if (mic.Flags != (flags | GssTokenFlags.SentByAcceptor) || mic.SequenceNumber != (ulong)(part.SequenceNumber ?? 0) || !mic.Verify(mechanisms, key, KerberosIana.KeyUsage.GSSAPI_ACCEPTOR_SIGN))
            throw new SmbInvalidResponseException("Invalid Kerberos mechanism list MIC.");

        if (!continuing)
            return null;

        var clientMic = GssMicToken.Create(mechanisms, key, flags: flags, sequenceNumber: (ulong)authenticator.SequenceNumber);
        return new SpnegoResponseToken(SpnegoState.AcceptCompleted) { MechanismListMic = clientMic.Encode() }.Encode();
    }
}
