using AuthServer.Constants;
using AuthServer.Core;
using AuthServer.Entities;
using AuthServer.Extensions;
using AuthServer.GrantManagement.Query;
using AuthServer.Tests.Core;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Text.Json;
using AuthServer.Authorization.Models;
using Xunit.Abstractions;

namespace AuthServer.Tests.IntegrationTest;

public class GrantManagementQueryIntegrationTest : BaseIntegrationTest
{
    public GrantManagementQueryIntegrationTest(WebApplicationFactory<Program> factory, ITestOutputHelper testOutputHelper)
        : base(factory, testOutputHelper)
    {
    }

    [Fact]
    public async Task Query_WithoutAccessToken_ExpectUnauthorizedWithInvalidRequest()
    {
        // Arrange and Act
        var grantResponse = await GrantManagementEndpointBuilder
            .WithGrantId("random")
            .Get();

        // Assert
        Assert.Equal(HttpStatusCode.Unauthorized, grantResponse.StatusCode);
        Assert.Single(grantResponse.WwwAuthenticate, x => x.Scheme == TokenTypeSchemaConstants.Bearer);
        Assert.Single(grantResponse.WwwAuthenticate, x => x.Scheme == TokenTypeSchemaConstants.DPoP);
    }

    [Fact]
    public async Task Query_WithoutGrantManagementQueryScope_ExpectForbidden()
    {
        // Arrange
        var identityProviderClient = await AddIdentityProviderClient();

        var registerResponse = await RegisterEndpointBuilder
            .WithClientName("web-app")
            .WithRedirectUris(["https://webapp.authserver.dk/callback"])
            .WithScope([ScopeConstants.UserInfo, ScopeConstants.OpenId])
            .Post();

        await AddUser();
        await AddAuthenticationContextReferences();

        var grantId = await CreateAuthorizationCodeGrant(registerResponse.ClientId, [AuthenticationMethodReferenceConstants.Password]);
        await Consent(UserConstants.SubjectIdentifier, registerResponse.ClientId, [ScopeConstants.UserInfo, ScopeConstants.OpenId], [], []);

        var proofKey = ProofKeyGenerator.GetProofKeyForCodeExchange();
        var authorizeResponse = await AuthorizeEndpointBuilder
            .WithClientId(registerResponse.ClientId)
            .WithAuthorizeUser(grantId)
            .WithCodeChallenge(proofKey.CodeChallenge)
            .WithScope([ScopeConstants.UserInfo, ScopeConstants.OpenId])
            .WithResource([identityProviderClient.ClientUri!])
            .Get();

        var tokenResponse = await TokenEndpointBuilder
            .WithClientId(registerResponse.ClientId)
            .WithClientSecret(registerResponse.ClientSecret!)
            .WithCode(authorizeResponse.Code!)
            .WithCodeVerifier(proofKey.CodeVerifier)
            .WithResource([identityProviderClient.ClientUri!])
            .WithGrantType(GrantTypeConstants.AuthorizationCode)
            .Post();

        // Act
        var grantResponse = await GrantManagementEndpointBuilder
            .WithGrantId(tokenResponse.Response!.GrantId!)
            .WithToken(tokenResponse.Response!.AccessToken)
            .Get();

        // Assert
        Assert.Equal(HttpStatusCode.Forbidden, grantResponse.StatusCode);
        Assert.Single(grantResponse.WwwAuthenticate, x => x.Scheme == TokenTypeSchemaConstants.Bearer);
        Assert.Single(grantResponse.WwwAuthenticate, x => x.Scheme == TokenTypeSchemaConstants.DPoP);
    }

    [Fact]
    public async Task Query_InvalidGrantId_ExpectNotFound()
    {
        var identityProviderClient = await AddIdentityProviderClient();

        var registerResponse = await RegisterEndpointBuilder
            .WithClientName("web-app")
            .WithRedirectUris(["https://webapp.authserver.dk/callback"])
            .WithScope([ScopeConstants.GrantManagementQuery, ScopeConstants.OpenId])
            .Post();

        await AddUser();
        await AddAuthenticationContextReferences();

        var grantId = await CreateAuthorizationCodeGrant(registerResponse.ClientId, [AuthenticationMethodReferenceConstants.Password]);
        await Consent(UserConstants.SubjectIdentifier, registerResponse.ClientId, [ScopeConstants.GrantManagementQuery, ScopeConstants.OpenId], [], []);

        var proofKey = ProofKeyGenerator.GetProofKeyForCodeExchange();
        var authorizeResponse = await AuthorizeEndpointBuilder
            .WithClientId(registerResponse.ClientId)
            .WithAuthorizeUser(grantId)
            .WithCodeChallenge(proofKey.CodeChallenge)
            .WithScope([ScopeConstants.GrantManagementQuery, ScopeConstants.OpenId])
            .WithResource([identityProviderClient.ClientUri!])
            .Get();

        var tokenResponse = await TokenEndpointBuilder
            .WithClientId(registerResponse.ClientId)
            .WithClientSecret(registerResponse.ClientSecret!)
            .WithCode(authorizeResponse.Code!)
            .WithCodeVerifier(proofKey.CodeVerifier)
            .WithResource([identityProviderClient.ClientUri!])
            .WithGrantType(GrantTypeConstants.AuthorizationCode)
            .Post();

        // Act
        var grantResponse = await GrantManagementEndpointBuilder
            .WithGrantId("invalid_grant_id")
            .WithToken(tokenResponse.Response!.AccessToken)
            .Get();

        // Assert
        Assert.Equal(HttpStatusCode.NotFound, grantResponse.StatusCode);
    }

    [Fact]
    public async Task Query_ClientDoesNotOwnGrant_ExpectForbidden()
    {
        var identityProviderClient = await AddIdentityProviderClient();

        var registerResponse = await RegisterEndpointBuilder
            .WithClientName("web-app")
            .WithRedirectUris(["https://webapp.authserver.dk/callback"])
            .WithScope([ScopeConstants.GrantManagementQuery, ScopeConstants.OpenId])
            .Post();

        var otherRegisterResponse = await RegisterEndpointBuilder
            .WithClientName("other-web-app")
            .WithRedirectUris(["https://other-webapp.authserver.dk/callback"])
            .WithScope([ScopeConstants.GrantManagementRevoke, ScopeConstants.OpenId])
            .Post();

        await AddUser();
        await AddAuthenticationContextReferences();

        var otherGrantId = await CreateAuthorizationCodeGrant(otherRegisterResponse.ClientId, [AuthenticationMethodReferenceConstants.Password]);
        var grantId = await CreateAuthorizationCodeGrant(registerResponse.ClientId, [AuthenticationMethodReferenceConstants.Password]);
        await Consent(UserConstants.SubjectIdentifier, registerResponse.ClientId, [ScopeConstants.GrantManagementQuery, ScopeConstants.OpenId], [], []);

        var proofKey = ProofKeyGenerator.GetProofKeyForCodeExchange();
        var authorizeResponse = await AuthorizeEndpointBuilder
            .WithClientId(registerResponse.ClientId)
            .WithAuthorizeUser(grantId)
            .WithCodeChallenge(proofKey.CodeChallenge)
            .WithScope([ScopeConstants.GrantManagementQuery, ScopeConstants.OpenId])
            .WithResource([identityProviderClient.ClientUri!])
            .Get();

        var tokenResponse = await TokenEndpointBuilder
            .WithClientId(registerResponse.ClientId)
            .WithClientSecret(registerResponse.ClientSecret!)
            .WithCode(authorizeResponse.Code!)
            .WithCodeVerifier(proofKey.CodeVerifier)
            .WithResource([identityProviderClient.ClientUri!])
            .WithGrantType(GrantTypeConstants.AuthorizationCode)
            .Post();

        // Act
        var grantResponse = await GrantManagementEndpointBuilder
            .WithGrantId(otherGrantId)
            .WithToken(tokenResponse.Response!.AccessToken)
            .Get();

        // Assert
        Assert.Equal(HttpStatusCode.Forbidden, grantResponse.StatusCode);
        Assert.Single(grantResponse.WwwAuthenticate, x => x.Scheme == TokenTypeSchemaConstants.Bearer);
        Assert.Single(grantResponse.WwwAuthenticate, x => x.Scheme == TokenTypeSchemaConstants.DPoP);
    }

    [Fact]
    public async Task Query_GrantWithConsent_ExpectGrant()
    {
        // Arrange
        var identityProviderClient = await AddIdentityProviderClient();
        var weatherReadAuthorizationDetailType = await AddWeatherReadAuthorizationDetailType();

        var registerResponse = await RegisterEndpointBuilder
            .WithClientName("web-app")
            .WithRedirectUris(["https://webapp.authserver.dk/callback"])
            .WithScope([ScopeConstants.GrantManagementQuery, ScopeConstants.OpenId, ScopeConstants.Profile])
            .WithAuthorizationDetailsTypes([weatherReadAuthorizationDetailType])
            .Post();

        await AddUser();
        await AddAuthenticationContextReferences();

        var grantId = await CreateAuthorizationCodeGrant(registerResponse.ClientId, [AuthenticationMethodReferenceConstants.Password]);
        await Consent(UserConstants.SubjectIdentifier, registerResponse.ClientId,
            [ScopeConstants.GrantManagementQuery, ScopeConstants.OpenId, ScopeConstants.Profile], [ClaimNameConstants.Name], [weatherReadAuthorizationDetailType]);

        var proofKey = ProofKeyGenerator.GetProofKeyForCodeExchange();
        var authorizeResponse = await AuthorizeEndpointBuilder
            .WithClientId(registerResponse.ClientId)
            .WithAuthorizeUser(grantId)
            .WithCodeChallenge(proofKey.CodeChallenge)
            .WithScope([ScopeConstants.GrantManagementQuery, ScopeConstants.OpenId, ScopeConstants.Profile])
            .WithAuthorizationDetails([new AuthorizationDetailDto
            {
                Type = weatherReadAuthorizationDetailType
            }])
            .WithResource([identityProviderClient.ClientUri!])
            .Get();

        var tokenResponse = await TokenEndpointBuilder
            .WithClientId(registerResponse.ClientId)
            .WithClientSecret(registerResponse.ClientSecret!)
            .WithCode(authorizeResponse.Code!)
            .WithCodeVerifier(proofKey.CodeVerifier)
            .WithResource([identityProviderClient.ClientUri!])
            .WithGrantType(GrantTypeConstants.AuthorizationCode)
            .Post();

        // Act
        var grantResponse = await GrantManagementEndpointBuilder
            .WithGrantId(tokenResponse.Response!.GrantId!)
            .WithToken(tokenResponse.Response!.AccessToken)
            .Get();

        // Assert
        Assert.Equal(HttpStatusCode.OK, grantResponse.StatusCode);

        var getGrantResponse = JsonSerializer.Deserialize<GetGrantResponse>(grantResponse.Content!);
        Assert.NotNull(getGrantResponse);

        var grant = (await ServiceProvider.GetRequiredService<AuthorizationDbContext>().FindAsync<AuthorizationGrant>([grantId], CancellationToken.None))!;
        Assert.Equal(grant.CreatedAuthTime.ToUnixTimeSeconds(), getGrantResponse.CreatedAt);
        Assert.Equal(grant.UpdatedAuthTime.ToUnixTimeSeconds(), getGrantResponse.UpdatedAt);

        Assert.Single(getGrantResponse.Claims);
        Assert.Equal(ClaimNameConstants.Name, getGrantResponse.Claims.Single());

        var scopeDto = Assert.Single(getGrantResponse.Scopes);

        var resource = Assert.Single(scopeDto.Resources);
        Assert.Equal(DiscoveryDocument.Issuer, resource);

        var expectedScopes = new List<string> { ScopeConstants.GrantManagementQuery, ScopeConstants.Profile, ScopeConstants.OpenId };
        Assert.Equivalent(expectedScopes, scopeDto.Scopes, strict: true);

        var authorizationDetail = Assert.Single(getGrantResponse.AuthorizationDetails);
        var authorizationDetailDto = authorizationDetail.Deserialize<AuthorizationDetailDto>();
        Assert.NotNull(authorizationDetailDto);
        Assert.Equal(weatherReadAuthorizationDetailType, authorizationDetailDto.Type);
        Assert.Empty(authorizationDetailDto.Locations);
    }
}