using Microsoft.Extensions.Configuration;

namespace Serilog.Sinks.Blackbox;

/// <summary>Settings from the <c>Blackbox</c> section. Everything has a working default except the encryption key.</summary>
public sealed class BlackboxOptions
{
    /// <summary>Shown on every event. Defaults to the project name.</summary>
    public string Application { get; set; } = "";

    public string Environment { get; set; } = "";

    /// <summary>A folder, or a file such as <c>C:\Logs\Checkout.Api\blackbox-.json</c>. The date is added before the extension.</summary>
    public string LogPath { get; set; } = "";

    public int RetentionDays { get; set; } = 180;

    /// <summary>A new file starts when the current one reaches this size.</summary>
    public long MaxFileBytes { get; set; } = 100L * 1024 * 1024;

    /// <summary>Longer request bodies are not recorded.</summary>
    public int MaxBodyBytes { get; set; } = 1024 * 1024;

    public BlackboxEncryptionOptions Encryption { get; set; } = new();

    internal static BlackboxOptions Load(IConfiguration configuration, string? application, string? environment)
    {
        var options = configuration.GetSection("Blackbox").Get<BlackboxOptions>() ?? new BlackboxOptions();
        if (!string.IsNullOrWhiteSpace(application))
            options.Application = application;
        if (string.IsNullOrWhiteSpace(options.Application))
            options.Application = AppDomain.CurrentDomain.FriendlyName;
        if (string.IsNullOrWhiteSpace(options.Environment))
            options.Environment = environment ?? "Production";
        return options;
    }

    internal string FilePath()
    {
        if (LogPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            return LogPath;
        if (!string.IsNullOrWhiteSpace(LogPath))
            return Path.Combine(LogPath, "blackbox-.json");

        var folder = string.Join("_", Application.Split(Path.GetInvalidFileNameChars()));
        return Path.Combine(OperatingSystem.IsWindows() ? @"C:\Logs" : "/var/log", folder, "blackbox-.json");
    }
}

public sealed class BlackboxEncryptionOptions
{
    /// <summary>Base64 of 32 random bytes. Without it, messages, bodies and errors are left out of the file.</summary>
    public string Key { get; set; } = "";
}
