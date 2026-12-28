using AuthServer.Authorization.Models;
using AuthServer.Constants;
using AuthServer.Core.Abstractions;
using AuthServer.Entities;
using AuthServer.Enums;
using AuthServer.Helpers;
using AuthServer.Tests.Core;
using AuthServer.TokenByGrant;
using AuthServer.TokenByGrant.TokenClientCredentialsGrant;
using Microsoft.Extensions.DependencyInjection;
using Xunit.Abstractions;

namespace AuthServer.Tests.UnitTest.TokenByGrant.TokenClientCredentialsGrant;
public class ClientCredentialsRequestProcessorTest : BaseUnitTest
{
    public ClientCredentialsRequestProcessorTest(ITestOutputHelper outputHelper)
        : base(outputHelper)
    {
    }

    [Fact]
    public async Task Process_BuildAccessToken_ExpectTokenResponse()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var processor = serviceProvider
            .GetRequiredService<IRequestProcessor<ClientCredentialsValidatedRequest, TokenResponse>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);
        var weatherClient = await GetResource();

        var scope = new[] { ScopeConstants.OpenId };
        var resource = new[] { weatherClient.ClientUri! };

        var authorizationDetails = GetAuthorizationDetails([
            new AuthorizationDetailDto
            {
                Type = AuthorizationDetailTypeConstants.OpenId
            }
        ]);

        var request = new ClientCredentialsValidatedRequest
        {
            Scope = scope,
            Resource = resource,
            ClientId = client.Id,
            AuthorizationDetailsDto = authorizationDetails
        };

        // Act
        var tokenResponse = await processor.Process(request, CancellationToken.None);

        // Assert
        Assert.Equal(client.AccessTokenExpiration, tokenResponse.ExpiresIn);
        Assert.Equal(ScopeConstants.OpenId, tokenResponse.Scope);
        Assert.True(TokenHelper.IsJws(tokenResponse.AccessToken));
        Assert.Equal(TokenTypeSchemaConstants.Bearer, tokenResponse.TokenType);

        Assert.NotNull(tokenResponse.AuthorizationDetails);
        Assert.Equal(authorizationDetails.RawJson.GetRawText(), tokenResponse.AuthorizationDetails.Value.GetRawText());
    }

    private async Task<Client> GetClient(string plainSecret)
    {
        var client = new Client("worker-app", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60);
        var hashedSecret = CryptographyHelper.HashPassword(plainSecret);
        client.SetSecret(hashedSecret);

        var clientCredentialsGrant = await GetGrantType(GrantTypeConstants.ClientCredentials);
        client.GrantTypes.Add(clientCredentialsGrant);

        var openIdAuthorizationDetailType = await GetAuthorizationDetailType(AuthorizationDetailTypeConstants.OpenId);
        client.AuthorizationDetailTypes.Add(openIdAuthorizationDetailType);

        var openIdScope = await GetScope(ScopeConstants.OpenId);
        client.Scopes.Add(openIdScope);

        await AddEntity(client);

        return client;
    }

    private async Task<Client> GetResource()
    {
        var weatherClient = new Client("weather-api", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60)
        {
            ClientUri = "https://weather.authserver.dk"
        };

        var openIdScope = await GetScope(ScopeConstants.OpenId);
        weatherClient.Scopes.Add(openIdScope);

        var openIdAuthorizationDetailType = await GetAuthorizationDetailType(AuthorizationDetailTypeConstants.OpenId);
        weatherClient.AuthorizationDetailTypes.Add(openIdAuthorizationDetailType);

        await AddEntity(weatherClient);

        return weatherClient;
    }
}
