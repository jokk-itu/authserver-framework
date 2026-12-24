namespace AuthServer.Authorization.Models;

internal class AuthorizationDetailsValidationResult
{
    public AuthorizationDetailsDto? AuthorizationDetails { get; init; }

    public AuthorizationDetailsError? Error { get; init; }

    public bool IsValid => Error is null;
}