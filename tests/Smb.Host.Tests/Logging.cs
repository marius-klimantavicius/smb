using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Smb.Host;

internal static class Logging
{
    internal static async Task RunAsync()
    {
        var directory = Directory.CreateTempSubdirectory("smb-host-logging-");
        try
        {
            string users = Path.Combine(directory.FullName, "users.json");
            string keytab = Path.Combine(directory.FullName, "service.keytab");
            File.WriteAllText(users, "[]");
            File.WriteAllBytes(keytab, [5, 2, 0, 0, 0, 0]); // Empty version-2 keytab with an end marker.

            foreach (string mode in new[] { "localdisk", "ntlm-auth", "encrypted", "multi-share", "mem-backend",
                "custom-auth", "kerberos-auth", "samba-kerberos-auth" })
            {
                string[] options = mode switch
                {
                    "multi-share" => ["--docs", directory.FullName, "--media", directory.FullName, "--scratch", directory.FullName],
                    "custom-auth" => ["--users", users],
                    "kerberos-auth" or "samba-kerberos-auth" => ["--keytab", keytab],
                    _ => []
                };
                await CheckHostAsync(mode, directory.FullName, options);
            }
            using var occupied = new TcpListener(IPAddress.Loopback, 0);
            occupied.Start();
            foreach (string address in new[] { occupied.LocalEndpoint.ToString()!, "127.0.0.1" })
            {
                await CheckHostAsync("mem-backend", directory.FullName, ["--addr", address], expectedErrorExit: 0);
                await CheckHostAsync("localdisk", directory.FullName, ["--addr", address], expectedErrorExit: 1);
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static async Task CheckHostAsync(string mode, string directory, string[] options, int? expectedErrorExit = null)
    {
        string hostAssembly = typeof(HostOptions).Assembly.Location;
        string hostExecutable = Path.ChangeExtension(hostAssembly, OperatingSystem.IsWindows() ? ".exe" : null);
        string? dotnetPath = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH");
        bool useAppHost = dotnetPath is null && File.Exists(hostExecutable);
        var start = new ProcessStartInfo(useAppHost ? hostExecutable : dotnetPath ?? "dotnet")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        if (!useAppHost)
            start.ArgumentList.Add(hostAssembly);
        foreach (string argument in new[] { mode, "--addr", "127.0.0.1:0", "--dir", directory })
            start.ArgumentList.Add(argument);
        foreach (string option in options)
            start.ArgumentList.Add(option);

        using var process = Process.Start(start) ?? throw new InvalidOperationException($"Failed to start {mode}.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> remainingStderr;
        try
        {
            const string prefix = "SMB server listening on ";
            if (expectedErrorExit is int exitCode)
            {
                string error = await process.StandardError.ReadToEndAsync(timeout.Token);
                await process.WaitForExitAsync(timeout.Token);
                if (process.ExitCode != exitCode || string.IsNullOrWhiteSpace(error) ||
                    error.Contains(prefix, StringComparison.Ordinal) || await stdout != "")
                    throw new InvalidOperationException($"Unexpected {mode} listener failure: exit {process.ExitCode}, stderr [{error}].");
                return;
            }
            string? line = await process.StandardError.ReadLineAsync(timeout.Token);
            if (line is null || !line.StartsWith(prefix, StringComparison.Ordinal) ||
                !IPEndPoint.TryParse(line.AsSpan(prefix.Length), out var endpoint) ||
                !endpoint.Address.Equals(IPAddress.Loopback) || endpoint.Port == 0)
                throw new InvalidOperationException($"Unexpected {mode} startup line on stderr [{line}].");

            remainingStderr = process.StandardError.ReadToEndAsync();
            using var client = new TcpClient();
            await client.ConnectAsync(endpoint.Address, endpoint.Port, timeout.Token);
            var stream = client.GetStream();
            client.Client.Shutdown(SocketShutdown.Send);
            if (await stream.ReadAsync(new byte[1], timeout.Token) != 0)
                throw new InvalidOperationException($"Unexpected {mode} response during disconnect.");
        }
        finally
        {
            if (!process.HasExited)
                process.Kill();
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        }

        if (await stdout != "" || await remainingStderr != "")
            throw new InvalidOperationException($"Expected one startup line on stderr for {mode}.");
    }
}
