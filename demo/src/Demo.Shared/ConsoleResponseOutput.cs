namespace NexusAuth.Demo;

// A response can contain tokens even in an error, unknown field or malformed
// body. Do not attempt to guess which fragments are safe to print.
internal static class ConsoleResponseOutput
{
    public static bool ShowSensitive => string.Equals(
        Environment.GetEnvironmentVariable("NEXUSAUTH_DEMO_SHOW_SENSITIVE"), "1", StringComparison.Ordinal);

    public static void WriteWarning(TextWriter error, bool showSensitive)
    {
        if (showSensitive)
            error.WriteLine("WARNING: sensitive demo output enabled; do not use shared logs or recordings.");
    }

    public static void WriteResponse(TextWriter output, string response, bool showSensitive) =>
        output.WriteLine(showSensitive ? response : "[Response body hidden; may contain credentials.]");

    public static void WriteToken(TextWriter output, string token, bool showSensitive) =>
        output.WriteLine(showSensitive ? token : "[Token hidden.]");
}
