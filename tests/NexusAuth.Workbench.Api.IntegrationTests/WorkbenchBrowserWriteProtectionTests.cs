using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Xunit;

namespace NexusAuth.Workbench.Api.IntegrationTests;

public sealed class WorkbenchBrowserWriteProtectionTests(
    WorkbenchAdministrationAuthorizationFixture fixture)
    : IClassFixture<WorkbenchAdministrationAuthorizationFixture>
{
    private const string WorkbenchOrigin = "https://workbench.example.test";

    [Theory]
    [InlineData(WorkbenchOrigin, true)]
    [InlineData("https://dashboard.example.test", true)]
    [InlineData("https://evil.example.test", false)]
    [InlineData("https://evil.test", false)]
    [InlineData("null", false)]
    [InlineData(null, false)]
    public async Task Cookie_write_requires_matching_origin_or_referer(
        string? origin,
        bool accepted)
    {
        using var client = await SignInAdministratorAsync();
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/users/{WorkbenchAdministrationAuthorizationFixture.TargetUserId}/revoke-tokens");
        if (origin is not null)
            request.Headers.Add("Origin", origin);

        using var response = await client.SendAsync(request);

        Assert.Equal(
            accepted ? HttpStatusCode.NoContent : HttpStatusCode.Forbidden,
            response.StatusCode);
        if (!accepted)
        {
            using var body = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync());
            Assert.Equal(
                "invalid_request_origin",
                body.RootElement.GetProperty("error").GetString());
        }
    }

    [Fact]
    public async Task Referer_fallback_is_accepted_when_origin_is_missing()
    {
        using var client = await SignInAdministratorAsync();
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/users/{WorkbenchAdministrationAuthorizationFixture.TargetUserId}/revoke-tokens");
        request.Headers.Add("Referer", WorkbenchOrigin + "/users");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    [Fact]
    public async Task Cookie_logout_rejects_untrusted_origin_without_destroying_the_session()
    {
        using var client = await SignInAdministratorAsync();
        using var rejected = new HttpRequestMessage(
            HttpMethod.Post,
            "/api/auth/logout");
        rejected.Headers.Add("Origin", "https://evil.example.test");

        using var rejectedResponse = await client.SendAsync(rejected);
        Assert.Equal(HttpStatusCode.Forbidden, rejectedResponse.StatusCode);
        using var stillSignedIn = await client.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.OK, stillSignedIn.StatusCode);

        using var accepted = new HttpRequestMessage(
            HttpMethod.Post,
            "/api/auth/logout");
        accepted.Headers.Add("Origin", WorkbenchOrigin);
        using var acceptedResponse = await client.SendAsync(accepted);
        Assert.Equal(HttpStatusCode.OK, acceptedResponse.StatusCode);
        using var signedOut = await client.GetAsync("/api/auth/me");
        Assert.Equal(HttpStatusCode.Unauthorized, signedOut.StatusCode);
    }

    [Fact]
    public async Task Bearer_writes_do_not_require_browser_origin_evidence()
    {
        using var client = fixture.CreateBearerClient(
            WorkbenchAdministrationAuthorizationFixture.AdministratorId);
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/users/{WorkbenchAdministrationAuthorizationFixture.TargetUserId}/revoke-tokens");
        request.Headers.Add("Origin", "https://evil.example.test");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    [Fact]
    public async Task An_unauthenticated_authorization_header_does_not_bypass_cookie_write_checks()
    {
        using var client = await SignInAdministratorAsync();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", "fictional-invalid-token");
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/users/{WorkbenchAdministrationAuthorizationFixture.TargetUserId}/revoke-tokens");
        request.Headers.Add("Origin", "https://evil.example.test");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    private async Task<HttpClient> SignInAdministratorAsync()
    {
        var client = fixture.CreateAnonymousClient(WorkbenchOrigin);
        using var signIn = await client.GetAsync(
            $"/__test/sign-in/{WorkbenchAdministrationAuthorizationFixture.AdministratorId}");
        Assert.Equal(HttpStatusCode.OK, signIn.StatusCode);
        return client;
    }
}
