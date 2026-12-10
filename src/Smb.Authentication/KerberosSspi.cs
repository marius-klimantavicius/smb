using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Smb.Authentication;

[SupportedOSPlatform("windows")]
internal static unsafe partial class KerberosSspi
{
    private const string Library = "secur32.dll";
    private const uint MutualAuth = 0x2;
    private const uint ReplayDetect = 0x4;
    private const uint SequenceDetect = 0x8;
    private const uint Confidentiality = 0x10;
    private const uint AllocateMemory = 0x100;
    private const uint Integrity = 0x10000;
    private const int ContinueNeeded = 0x00090312;
    private const uint NativeDataRepresentation = 0x10;
    private const int DataBuffer = 1;
    private const int TokenBuffer = 2;

    internal static Handle AcquireCurrentCredential() => AcquireCredential("Kerberos", 2 /* SECPKG_CRED_OUTBOUND */, 0);

    internal static byte[] Initialize(Handle credential, Handle context, string principal, ReadOnlySpan<byte> token, bool first)
    {
        fixed (byte* bytes = token)
        {
            var input = new Buffer(TokenBuffer, bytes, token.Length);
            var inputDescriptor = new Descriptor(&input, 1);
            var output = new Buffer(TokenBuffer, null, 0);
            var outputDescriptor = new Descriptor(&output, 1);

            try
            {
                var status = InitializeSecurityContextW(credential, first ? 0 : context.DangerousGetHandle(), principal,
                    MutualAuth | Integrity | Confidentiality | ReplayDetect | SequenceDetect | AllocateMemory,
                    0, NativeDataRepresentation, first ? null : &inputDescriptor, 0, context, &outputDescriptor, out var flags, out _);
                if (first && status == ContinueNeeded && output.Length > 0)
                    return output.AsSpan().ToArray();

                Check(status);
                if (first || (flags & (MutualAuth | Integrity)) != (MutualAuth | Integrity))
                    throw new AuthenticationException("Windows Kerberos did not establish mutual authentication and integrity.");

                return output.AsSpan().ToArray();
            }
            finally
            {
                if (output.Bytes != null)
                    FreeContextBuffer(output.Bytes);
            }
        }
    }

    internal static byte[] GetSessionKey(Handle context)
    {
        SessionKey key = default;
        Check(QueryContextAttributesW(context, 9 /* SECPKG_ATTR_SESSION_KEY */, &key));

        try
        {
            if (key.Length <= 0 || key.Bytes == null)
                throw new AuthenticationException("Windows Kerberos returned an empty SMB session key.");

            var result = new byte[16];
            new ReadOnlySpan<byte>(key.Bytes, Math.Min(key.Length, result.Length)).CopyTo(result);
            return result;
        }
        finally
        {
            FreeContextBuffer(key.Bytes);
        }
    }

    internal static byte[] Sign(Handle context, ReadOnlySpan<byte> message)
    {
        ContextSizes sizes = default;
        Check(QueryContextAttributesW(context, 0 /* SECPKG_ATTR_SIZES */, &sizes));

        var signature = new byte[sizes.MaxSignature];
        fixed (byte* signatureBytes = signature, messageBytes = message)
        {
            var buffers = stackalloc Buffer[2];
            buffers[0] = new Buffer(TokenBuffer, signatureBytes, signature.Length);
            buffers[1] = new Buffer(DataBuffer, messageBytes, message.Length);

            var descriptor = new Descriptor(buffers, 2);
            Check(MakeSignature(context, 0, &descriptor, 0));
            return signature.AsSpan(0, buffers[0].Length).ToArray();
        }
    }

    internal static void Verify(Handle context, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        fixed (byte* signatureBytes = signature, messageBytes = message)
        {
            var buffers = stackalloc Buffer[2];
            buffers[0] = new Buffer(TokenBuffer, signatureBytes, signature.Length);
            buffers[1] = new Buffer(DataBuffer, messageBytes, message.Length);

            var descriptor = new Descriptor(buffers, 2);
            Check(VerifySignature(context, &descriptor, 0, out _));
        }
    }

    private static Handle AcquireCredential(string package, int use, nint authData)
    {
        var credential = new Handle(credential: true);
        try
        {
            Check(AcquireCredentialsHandleW(null, package, use, 0, authData, 0, 0, credential, out _));
            return credential;
        }
        catch
        {
            credential.Dispose();
            throw;
        }
    }

    private static void Check(int status)
    {
        if (status != 0)
            throw new AuthenticationException($"Windows Kerberos authentication failed (0x{status:X8}).", new Win32Exception(status));
    }

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int AcquireCredentialsHandleW(string? principal, string package, int use, nint logonId, nint authData, nint getKey, nint getKeyArgument, Handle credential, out long expiry);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int InitializeSecurityContextW(
        Handle credential,
        nint previousContext,
        string target,
        uint requirements,
        uint reserved,
        uint representation,
        Descriptor* input,
        uint reserved2,
        Handle newContext,
        Descriptor* output,
        out uint attributes,
        out long expiry);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int QueryContextAttributesW(Handle context, int attribute, void* value);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int MakeSignature(Handle context, uint quality, Descriptor* message, uint sequence);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int VerifySignature(Handle context, Descriptor* message, uint sequence, out uint quality);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int FreeContextBuffer(void* buffer);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int FreeCredentialsHandle(nint credential);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DeleteSecurityContext(nint context);

    // SSPI represents both credentials and contexts with two pointer-sized values.
    internal sealed class Handle : SafeHandle
    {
        private readonly bool _credential;
        private readonly Handle? _owner;

        public override bool IsInvalid => handle == 0;

        internal Handle(bool credential) : base(0, ownsHandle: true)
        {
            _credential = credential;

            var storage = (nint*)NativeMemory.Alloc((nuint)(2 * sizeof(nint)));
            storage[0] = storage[1] = -1; // SecInvalidateHandle
            SetHandle((nint)storage);
        }

        private Handle(Handle owner) : base(0, ownsHandle: true)
        {
            _owner = owner;

            var retained = false;
            owner.DangerousAddRef(ref retained);
            SetHandle(owner.DangerousGetHandle());
        }

        internal Handle Share()
        {
            ObjectDisposedException.ThrowIf(IsClosed, this);
            return new Handle(_owner ?? this);
        }

        protected override bool ReleaseHandle()
        {
            if (_owner is not null)
            {
                _owner.DangerousRelease();
                return true;
            }

            var storage = (nint*)handle;
            var status = 0;
            if (storage[0] != -1 && storage[1] != -1)
                status = _credential ? FreeCredentialsHandle(handle) : DeleteSecurityContext(handle);

            NativeMemory.Free(storage);
            return status == 0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Buffer
    {
        public int Length;
        public int Type;
        public byte* Bytes;

        public Buffer(int type, byte* bytes, int length)
        {
            Type = type;
            Bytes = bytes;
            Length = length;
        }

        public readonly ReadOnlySpan<byte> AsSpan() => new ReadOnlySpan<byte>(Bytes, Length);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Descriptor
    {
        public int Version;
        public int Count;
        public Buffer* Buffers;

        public Descriptor(Buffer* buffers, int count)
        {
            Version = 0;
            Count = count;
            Buffers = buffers;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SessionKey
    {
        public int Length;
        public byte* Bytes;

        public SessionKey() { }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ContextSizes
    {
        public int MaxToken;
        public int MaxSignature;
        public int BlockSize;
        public int SecurityTrailer;

        public ContextSizes() { }
    }
}
