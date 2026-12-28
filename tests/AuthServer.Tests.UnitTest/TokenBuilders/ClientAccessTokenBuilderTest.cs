using AuthServer.Authorization.Models;
using AuthServer.Constants;
using AuthServer.Entities;
using AuthServer.Enums;
using AuthServer.Tests.Core;
using AuthServer.TokenBuilders;
using AuthServer.TokenBuilders.Abstractions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using System.Text.Json;
using Xunit.Abstractions;

namespace AuthServer.Tests.UnitTest.TokenBuilders;

public class ClientAccessTokenBuilderTest(ITestOutputHelper outputHelper) : BaseUnitTest(outputHelper)
{
    [Fact]
    public async Task BuildToken_RequireReferenceToken_ExpectReferenceToken()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var accessTokenBuilder = serviceProvider.GetRequiredService<ITokenBuilder<ClientAccessTokenArguments>>();
        var client = await GetClient(true);

        var authorizationDetails = GetAuthorizationDetails([
            new AuthorizationDetailDto
            {
                Type = AuthorizationDetailTypeConstants.OpenId
            },
            new AuthorizationDetailDto
            {
                Type = AuthorizationDetailTypeConstants.Profile
            }
        ]);

        // Act
        var accessToken = await accessTokenBuilder.BuildToken(new ClientAccessTokenArguments
        {
            ClientId = client.Id,
            Scope = [ScopeConstants.OpenId],
            Resource = ["https://localhost:5000"],
            AuthorizationDetails = authorizationDetails
        }, CancellationToken.None);
        await IdentityContext.SaveChangesAsync();

        // Assert
        var token = IdentityContext.Set<ClientAccessToken>().Include(x => x.Client).Single();
        Assert.Equal(accessToken, token.Reference);
        Assert.Equal(client.Id, token.Client.Id);
        Assert.Equal(DiscoveryDocument.Issuer, token.Issuer);
        Assert.Equal(ScopeConstants.OpenId, token.Scope);
        Assert.NotNull(token.ExpiresAt);
        Assert.Equal("https://localhost:5000", token.Audience);
        Assert.Null(token.SubjectActor);
        Assert.Equal(authorizationDetails.RawJson.GetRawText(), token.AuthorizationDetails);
    }

    [Theory]
    [InlineData(SigningAlg.RsaSha256)]
    [InlineData(SigningAlg.RsaSha384)]
    [InlineData(SigningAlg.RsaSha512)]
    [InlineData(SigningAlg.RsaSsaPssSha256)]
    [InlineData(SigningAlg.RsaSsaPssSha384)]
    [InlineData(SigningAlg.RsaSsaPssSha512)]
    [InlineData(SigningAlg.EcdsaSha256)]
    [InlineData(SigningAlg.EcdsaSha384)]
    [InlineData(SigningAlg.EcdsaSha512)]
    [InlineData(SigningAlg.MlDsa44)]
    [InlineData(SigningAlg.MlDsa65)]
    [InlineData(SigningAlg.MlDsa87)]
    public async Task BuildToken_StructuredToken_ExpectJwt(SigningAlg signingAlg)
    {
        // Arrange
        TokenSigningAlg = signingAlg;
        var serviceProvider = BuildServiceProvider();
        var accessTokenBuilder = serviceProvider.GetRequiredService<ITokenBuilder<ClientAccessTokenArguments>>();
        var client = await GetClient(false);

        var authorizationDetails = GetAuthorizationDetails([
            new AuthorizationDetailDto
            {
                Type = AuthorizationDetailTypeConstants.OpenId
            },
            new AuthorizationDetailDto
            {
                Type = AuthorizationDetailTypeConstants.Profile
            }
        ]);

        var scope = new[] { ScopeConstants.OpenId, ScopeConstants.UserInfo };
        var resource = new[] { "https://localhost:5000", "https://localhost:5001" };
        const string jkt = "jkt";
        const string subjectActor = "subjectActor";

        // Act
        var accessToken = await accessTokenBuilder.BuildToken(new ClientAccessTokenArguments
        {
            ClientId = client.Id,
            Scope = scope,
            Resource = resource,
            AuthorizationDetails = authorizationDetails,
            Jkt = jkt,
            SubjectActor = subjectActor
        }, CancellationToken.None);
        await IdentityContext.SaveChangesAsync();

        // Assert
        var jsonWebTokenHandler = new JsonWebTokenHandler();
        var validatedTokenResult = await jsonWebTokenHandler.ValidateTokenAsync(accessToken,
            new TokenValidationParameters
            {
                IssuerSigningKey = JwksDocument.GetSigningKey(signingAlg),
                ValidAudience = "https://localhost:5000",
                ValidIssuer = DiscoveryDocument.Issuer,
                ValidTypes = [TokenTypeHeaderConstants.AccessToken]
            });

        Assert.NotNull(validatedTokenResult);
        Assert.Null(validatedTokenResult.Exception);
        Assert.True(validatedTokenResult.IsValid);
        Assert.NotNull(validatedTokenResult.Claims[ClaimNameConstants.Jti].ToString());
        Assert.Equal(scope, validatedTokenResult.Claims[ClaimNameConstants.Scope].ToString()!.Split(' '));
        Assert.Equal(client.Id, validatedTokenResult.Claims[ClaimNameConstants.ClientId].ToString());
        Assert.Equal(client.Id, validatedTokenResult.Claims[ClaimNameConstants.Sub].ToString());
        Assert.Equal(resource, validatedTokenResult.Claims[ClaimNameConstants.Aud]);

        var confirmation = JsonSerializer.Deserialize<Dictionary<string, object>>(validatedTokenResult.Claims[ClaimNameConstants.Cnf].ToString()!);
        Assert.NotNull(confirmation);
        Assert.Equal(jkt, confirmation[ClaimNameConstants.Jkt].ToString());

        var act = JsonSerializer.Deserialize<Dictionary<string, object>>(validatedTokenResult.Claims[ClaimNameConstants.Act].ToString()!);
        Assert.NotNull(act);
        Assert.Equal(subjectActor, act[ClaimNameConstants.Sub].ToString());

        validatedTokenResult.Claims.TryGetValue(ClaimNameConstants.AuthorizationDetails, out var authorizationDetailsDto);
        Assert.NotNull(authorizationDetailsDto);
        Assert.Equal(authorizationDetails.RawJson.GetRawText(), JsonSerializer.SerializeToElement(authorizationDetailsDto).GetRawText());
    }

    private async Task<Client> GetClient(bool requireReferenceToken)
    {
        var openIdScope = await IdentityContext
            .Set<Scope>()
            .SingleAsync(x => x.Name == ScopeConstants.OpenId);

        var client = new Client("PinguApp", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60)
        {
            RequireReferenceToken = requireReferenceToken,
            AccessTokenExpiration = 300,
            SubjectType = SubjectType.Public
        };

        client.Scopes.Add(openIdScope);
        await AddEntity(client);
        return client;
    }
}