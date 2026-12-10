using System.Globalization;
using Microsoft.AspNetCore.Mvc;
using NexusAuth.Application;
using NexusAuth.Application.Clients;
using NexusAuth.Application.Services.ApiResources;
using NexusAuth.Domain.Entities;
using NexusAuth.Host.Filters;

namespace NexusAuth.Host.Controllers;

[ApiController]
[Route("openapi/v1")]
public sealed class OpenApiController(IClientService clientService, IApiResourceService apiResourceService) : ControllerBase
{
    [HttpGet("applications")]
    [OpenApiAuthorize(OpenApiCredential.TargetTypeApplication)]
    public async Task<IReadOnlyList<OpenApiApplicationDto>> GetApplications(
        [FromQuery] string? keyword,
        [FromQuery] int? page = null,
        [FromQuery] int? pageSize = null,
        CancellationToken ct = default)
    {
        if (page is null && pageSize is null)
        {
            var clients = await clientService.GetAllAsync(keyword, isActive: true, ct);
            return clients.Select(client => new OpenApiApplicationDto(
                client.Id,
                client.ClientId,
                client.ClientName,
                client.Description,
                client.IsActive,
                client.CreatedAt)).ToArray();
        }

        var result = await clientService.GetPagedAsync(
            keyword,
            isActive: true,
            NormalizePage(page),
            NormalizePageSize(pageSize),
            ct);
        SetPagingHeaders(result);
        return result.Items.Select(client => new OpenApiApplicationDto(
            client.Id,
            client.ClientId,
            client.ClientName,
            client.Description,
            client.IsActive,
            client.CreatedAt)).ToArray();
    }

    [HttpGet("service-resources")]
    [OpenApiAuthorize(OpenApiCredential.TargetTypeServiceResource)]
    public async Task<IReadOnlyList<OpenApiServiceResourceDto>> GetServiceResources(
        [FromQuery] string? keyword,
        [FromQuery] int? page = null,
        [FromQuery] int? pageSize = null,
        CancellationToken ct = default)
    {
        if (page is null && pageSize is null)
        {
            var resources = await apiResourceService.GetAllAsync(keyword, isActive: true, ct);
            return resources.Select(resource => new OpenApiServiceResourceDto(
                resource.Id,
                resource.Name,
                resource.DisplayName,
                resource.Audience,
                resource.Description,
                resource.IsActive,
                resource.CreatedAt)).ToArray();
        }

        var result = await apiResourceService.GetPagedAsync(
            keyword,
            isActive: true,
            NormalizePage(page),
            NormalizePageSize(pageSize),
            ct);
        SetPagingHeaders(result);
        return result.Items.Select(resource => new OpenApiServiceResourceDto(
            resource.Id,
            resource.Name,
            resource.DisplayName,
            resource.Audience,
            resource.Description,
            resource.IsActive,
            resource.CreatedAt)).ToArray();
    }

    private void SetPagingHeaders<T>(PagedResult<T> result)
    {
        var totalPages = Math.Max(1, (int)Math.Ceiling(result.Total / (double)result.PageSize));
        Response.Headers["X-Total-Count"] = result.Total.ToString(CultureInfo.InvariantCulture);
        Response.Headers["X-Page"] = result.Page.ToString(CultureInfo.InvariantCulture);
        Response.Headers["X-Page-Size"] = result.PageSize.ToString(CultureInfo.InvariantCulture);
        Response.Headers["X-Total-Pages"] = totalPages.ToString(CultureInfo.InvariantCulture);
    }

    private static int NormalizePage(int? page) => Math.Max(1, page ?? 1);

    private static int NormalizePageSize(int? pageSize) =>
        Math.Clamp(pageSize ?? 100, 1, 100);
}

public sealed record OpenApiApplicationDto(Guid Id, string ClientId, string ClientName, string? Description, bool IsActive, DateTimeOffset CreatedAt);
public sealed record OpenApiServiceResourceDto(Guid Id, string Name, string DisplayName, string Audience, string? Description, bool IsActive, DateTimeOffset CreatedAt);
