using AuthServer.Authorization.Models;

namespace AuthServer.Repositories.Models;

internal class AuthorizationGrantConsentDto
{
    public required string AuthorizationGrantId { get; init; }
    public required IReadOnlyCollection<string> Scopes { get; init; }
    public required IReadOnlyCollection<string> Resources { get; init; }
    public required IReadOnlyCollection<AuthorizationDetailDto> AuthorizationDetails { get; init; }
}