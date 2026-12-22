using System.Text.Json;

namespace AuthServer.Authorization.Abstractions;

public interface IExtendedAuthorizationDetailValidator
{
    /// <summary>
    /// Validate the json object of a single type.
    /// </summary>
    /// <param name="authorizationDetail"></param>
    /// <param name="cancellationToken"></param>
    /// <returns>true if validation is successful, otherwise false.</returns>
    Task<bool> ValidateAuthorizationDetail(JsonElement authorizationDetail, CancellationToken cancellationToken);
}