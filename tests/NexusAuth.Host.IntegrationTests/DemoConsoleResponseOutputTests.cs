using NexusAuth.Demo;
using Xunit;

namespace NexusAuth.Host.IntegrationTests;

public sealed class DemoConsoleResponseOutputTests
{
    [Theory]
    [InlineData("{\"access_token\":\"fictional-access-token\",\"refresh_token\":\"fictional-refresh-token\",\"id_token\":\"fictional-id-token\"}")]
    [InlineData("{\"error\":\"invalid_grant\",\"error_description\":\"fictional-refresh-token\"}")]
    [InlineData("malformed: fictional-access-token")]
    public void Default_output_never_prints_response_or_token(string response)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        ConsoleResponseOutput.WriteWarning(error, false);
        ConsoleResponseOutput.WriteResponse(output, response, false);
        ConsoleResponseOutput.WriteToken(output, "fictional-refresh-token", false);
        Assert.DoesNotContain("fictional-", output.ToString() + error);
    }

    [Fact]
    public void Explicit_debug_mode_prints_full_output_and_warns()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        ConsoleResponseOutput.WriteWarning(error, true);
        ConsoleResponseOutput.WriteResponse(output, "{\"access_token\":\"fictional-access-token\"}", true);
        ConsoleResponseOutput.WriteToken(output, "fictional-refresh-token", true);
        Assert.Contains("fictional-access-token", output.ToString());
        Assert.Contains("fictional-refresh-token", output.ToString());
        Assert.Contains("shared logs", error.ToString());
    }
}
