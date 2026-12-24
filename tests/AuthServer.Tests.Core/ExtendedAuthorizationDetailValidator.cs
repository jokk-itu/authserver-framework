using System.Text.Json;
using AuthServer.Authorization.Abstractions;

namespace AuthServer.Tests.Core;

public class ExtendedAuthorizationDetailValidator : IExtendedAuthorizationDetailValidator
{
    public Task<bool> ValidateAuthorizationDetail(JsonElement authorizationDetail, CancellationToken cancellationToken)
    {
        return Task.FromResult(true);
    }
}