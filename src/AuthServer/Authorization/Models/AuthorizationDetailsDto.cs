using System.Text.Json;

namespace AuthServer.Authorization.Models;

public class AuthorizationDetailsDto
{
    public JsonElement RawJson { get; set; }

    public IReadOnlyCollection<AuthorizationDetailDto> AuthorizationDetails { get; init; } = [];
}