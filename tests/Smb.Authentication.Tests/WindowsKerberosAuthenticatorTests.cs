using System.Runtime.Versioning;
using System.Security.Principal;
using Smb.Authentication;

public static class WindowsKerberosAuthenticatorTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    [Fact(Skip = "Requires Windows SSPI.", SkipUnless = nameof(IsWindows))]
    [SupportedOSPlatform("windows")]
    public static async Task RejectsNtlmOnlyOffer()
    {
        using var ntlm = new NtlmInitiator("test");
        var offer = await new SpnegoInitiator(ntlm).NegotiateAsync();
        using var server = (WindowsKerberosAuthenticator)WindowsKerberosAuthenticator.CreateFactory()();
        await Assert.ThrowsAsync<LogonFailedException>(() => server.AcceptAsync(offer).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => server.AcceptAsync(offer).AsTask());
    }

    [Fact(Skip = "Requires Windows SSPI.", SkipUnless = nameof(IsWindows))]
    [SupportedOSPlatform("windows")]
    public static async Task DomainExchangeReturnsClientIdentityAndMatchingSmbKey()
    {
        var host = Environment.GetEnvironmentVariable("SMB_WINDOWS_ACCEPTOR_HOST");
        Assert.SkipWhen(string.IsNullOrEmpty(host), "Set SMB_WINDOWS_ACCEPTOR_HOST to a DNS name whose CIFS SPN belongs to the test process account.");

        using var initiator = new WindowsKerberosInitiator();
        using var exchange = initiator.CreateForHost(host);
        var client = new SpnegoInitiator(exchange);
        using var server = (WindowsKerberosAuthenticator)WindowsKerberosAuthenticator.CreateFactory()();
        var result = await server.AcceptAsync(await client.NegotiateAsync());
        if (result.Identity is null)
        {
            Assert.Null(result.SessionKey);
            Assert.NotNull(result.OutputToken);
            result = await server.AcceptAsync(await client.AuthenticateAsync(result.OutputToken));
        }

        await client.CompleteAsync(result.OutputToken);
        Assert.NotNull(result.SessionKey);
        Assert.Equal(client.SessionKey, result.SessionKey);
        Assert.NotNull(result.Identity);

        using var current = WindowsIdentity.GetCurrent();
        Assert.Equal(current.User!.Value, result.Identity.Sid);
        Assert.Equal(current.Name, result.Identity.Domain + "\\" + result.Identity.Username, ignoreCase: true);
        Assert.Contains(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null).Value, result.Identity.Groups!);
    }
}
