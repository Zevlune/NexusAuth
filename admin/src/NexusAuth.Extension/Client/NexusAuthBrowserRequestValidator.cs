using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace NexusAuth.Extension;

/// <summary>Validates browser-provided origin evidence for Cookie-authenticated writes.</summary>
public interface INexusAuthBrowserRequestValidator
{
    /// <summary>
    /// Returns true for safe methods and principals authenticated by the Bearer scheme.
    /// Cookie-authenticated writes require Origin, or Referer when Origin is absent,
    /// to match an allowed origin.
    /// </summary>
    bool IsAllowed(HttpContext context);
}

/// <summary>Default Origin/Referer validator for Cookie-authenticated write requests.</summary>
public sealed class NexusAuthBrowserRequestValidator(
    IOptionsMonitor<NexusAuthClientOptions> options,
    NexusAuthClientSetup setup) : INexusAuthBrowserRequestValidator
{
    /// <inheritdoc />
    public bool IsAllowed(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var request = context.Request;
        if (!IsWriteMethod(request.Method))
            return true;

        var authenticatedIdentities = context.User.Identities
            .Where(identity => identity.IsAuthenticated)
            .ToArray();
        if (authenticatedIdentities.Length == 0)
            return true; // Authorization middleware owns unauthenticated responses.

        if (setup.EnableBearer
            && authenticatedIdentities.Any(identity =>
                string.Equals(
                    identity.AuthenticationType,
                    setup.BearerScheme,
                    StringComparison.Ordinal)))
        {
            return true;
        }

        // This middleware only protects principals produced by the SDK cookie scheme.
        if (!authenticatedIdentities.Any(identity =>
                string.Equals(
                    identity.AuthenticationType,
                    setup.CookieScheme,
                    StringComparison.Ordinal)))
        {
            return true;
        }

        if (!TryGetRequestOrigin(request, out var proofOrigin))
            return false;

        var settings = options.CurrentValue;
        var allowedOrigins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddRequestOrigin(request, allowedOrigins);
        AddConfiguredOrigin(settings.FrontendBaseUri, allowedOrigins);
        foreach (var origin in settings.BrowserRequests.AllowedOrigins)
            AddConfiguredOrigin(origin, allowedOrigins);

        return allowedOrigins.Contains(proofOrigin);
    }

    internal static bool TryNormalizeOrigin(
        string? value,
        bool allowPath,
        out string origin)
    {
        origin = string.Empty;
        if (string.IsNullOrWhiteSpace(value))
            return false;

        var candidate = value.Trim();
        if (candidate.IndexOfAny([',', ' ', '\t', '\r', '\n']) >= 0
            || !Uri.TryCreate(candidate, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("http" or "https")
            || string.IsNullOrEmpty(uri.Host)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || (!allowPath
                && (!string.IsNullOrEmpty(uri.Query)
                    || !string.IsNullOrEmpty(uri.Fragment)
                    || uri.AbsolutePath is not ("" or "/"))))
        {
            return false;
        }

        var host = uri.HostNameType == UriHostNameType.IPv6
            ? $"[{uri.Host.Trim('[', ']')}]"
            : uri.Host.ToLowerInvariant();
        origin = uri.IsDefaultPort
            ? $"{uri.Scheme.ToLowerInvariant()}://{host}"
            : $"{uri.Scheme.ToLowerInvariant()}://{host}:{uri.Port}";
        return true;
    }

    private static bool TryGetRequestOrigin(HttpRequest request, out string origin)
    {
        origin = string.Empty;
        if (request.Headers.TryGetValue(HeaderNames.Origin, out var origins))
        {
            return origins.Count == 1
                && TryNormalizeOrigin(origins[0], allowPath: false, out origin);
        }

        if (request.Headers.TryGetValue(HeaderNames.Referer, out var referers))
        {
            return referers.Count == 1
                && TryNormalizeOrigin(referers[0], allowPath: true, out origin);
        }

        return false;
    }

    private static void AddRequestOrigin(
        HttpRequest request,
        HashSet<string> allowedOrigins)
    {
        var origin = $"{request.Scheme}://{request.Host.Value}";
        if (TryNormalizeOrigin(origin, allowPath: false, out var normalized))
            allowedOrigins.Add(normalized);
    }

    private static void AddConfiguredOrigin(
        string? value,
        HashSet<string> allowedOrigins)
    {
        if (TryNormalizeOrigin(value, allowPath: true, out var normalized))
            allowedOrigins.Add(normalized);
    }

    private static bool IsWriteMethod(string method) =>
        HttpMethods.IsPost(method)
        || HttpMethods.IsPut(method)
        || HttpMethods.IsPatch(method)
        || HttpMethods.IsDelete(method);
}
