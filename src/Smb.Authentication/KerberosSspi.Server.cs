using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Smb.Authentication;

internal static unsafe partial class KerberosSspi
{
    private const uint AcceptIntegrity = 0x20000; // ASC_REQ_INTEGRITY differs from ISC_REQ_INTEGRITY.

    internal static Handle AcquireInboundCredential()
    {
        const string kerberos = "Kerberos";
        fixed (char* package = kerberos)
        {
            // Let SSPI process SPNEGO with the service's default credentials and only the Kerberos package.
            var identity = new AuthIdentityEx(package, kerberos.Length);
            return AcquireCredential("Negotiate", 1 /* SECPKG_CRED_INBOUND */, (nint)(&identity));
        }
    }

    internal static byte[] Accept(Handle credential, Handle context, ReadOnlySpan<byte> token, bool first, out bool complete)
    {
        fixed (byte* bytes = token)
        {
            var input = new Buffer(TokenBuffer, bytes, token.Length);
            var inputDescriptor = new Descriptor(&input, 1);
            var output = new Buffer(TokenBuffer, null, 0);
            var outputDescriptor = new Descriptor(&output, 1);

            try
            {
                var status = AcceptSecurityContext(credential, first ? 0 : context.DangerousGetHandle(), &inputDescriptor,
                    MutualAuth | AcceptIntegrity | ReplayDetect | SequenceDetect | AllocateMemory,
                    NativeDataRepresentation, context, &outputDescriptor, out var flags, out _);
                complete = status == 0;
                if (!complete && status != ContinueNeeded)
                    throw new LogonFailedException();

                if (complete && (flags & (MutualAuth | AcceptIntegrity)) != (MutualAuth | AcceptIntegrity))
                    throw new LogonFailedException();

                return output.AsSpan().ToArray();
            }
            finally
            {
                if (output.Bytes != null)
                    FreeContextBuffer(output.Bytes);
            }
        }
    }

    internal static Identity GetClientIdentity(Handle context)
    {
        NegotiationInfo negotiation = default;
        Check(QueryContextAttributesW(context, 12 /* SECPKG_ATTR_NEGOTIATION_INFO */, &negotiation));

        try
        {
            if (negotiation.Package == null || !string.Equals(Marshal.PtrToStringUni((nint)negotiation.Package->Name), "Kerberos", StringComparison.OrdinalIgnoreCase))
                throw new LogonFailedException();
        }
        finally
        {
            FreeContextBuffer(negotiation.Package);
        }

        Check(QuerySecurityContextToken(context, out var token));
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        {
            if (identity.User is not { } sid || identity.IsAnonymous)
                throw new LogonFailedException();

            var name = identity.Name;
            var separator = name.IndexOf('\\');

            // WindowsIdentity.Groups filters disabled, deny-only and logon SIDs.
            var groups = identity.Groups?.Select(group => group.Value).ToArray();
            return new Identity(name[(separator + 1)..], separator < 0 ? "" : name[..separator], sid.Value, groups);
        }
    }

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int AcceptSecurityContext(
        Handle credential,
        nint previousContext,
        Descriptor* input,
        uint requirements,
        uint representation,
        Handle newContext,
        Descriptor* output,
        out uint attributes,
        out long expiry);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int QuerySecurityContextToken(Handle context, out SafeAccessTokenHandle token);

    [StructLayout(LayoutKind.Sequential)]
    private struct AuthIdentityEx
    {
        public uint Version;
        public uint Length;
        public char* User;
        public uint UserLength;
        public char* Domain;
        public uint DomainLength;
        public char* Password;
        public uint PasswordLength;
        public uint Flags;
        public char* PackageList;
        public uint PackageListLength;

        public AuthIdentityEx(char* packageList, int length)
        {
            Version = 0x200; // SEC_WINNT_AUTH_IDENTITY_VERSION
            Length = (uint)sizeof(AuthIdentityEx);
            Flags = 2; // SEC_WINNT_AUTH_IDENTITY_UNICODE
            PackageList = packageList;
            PackageListLength = (uint)length;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NegotiationInfo
    {
        public PackageInfo* Package;
        public uint State;

        public NegotiationInfo() { }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PackageInfo
    {
        public uint Capabilities;
        public ushort Version;
        public ushort RpcId;
        public uint MaxToken;
        public char* Name;
        public char* Comment;

        public PackageInfo() { }
    }
}
