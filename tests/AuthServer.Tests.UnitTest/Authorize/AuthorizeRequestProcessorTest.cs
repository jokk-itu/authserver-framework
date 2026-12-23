using System.Text.Json;
using AuthServer.Authorization.Models;
using AuthServer.Authorize;
using AuthServer.Constants;
using AuthServer.Core.Abstractions;
using AuthServer.Entities;
using AuthServer.Enums;
using AuthServer.Helpers;
using AuthServer.Tests.Core;
using Microsoft.Extensions.DependencyInjection;
using Xunit.Abstractions;

namespace AuthServer.Tests.UnitTest.Authorize;

public class AuthorizeRequestProcessorTest : BaseUnitTest
{
    public AuthorizeRequestProcessorTest(ITestOutputHelper outputHelper)
        : base(outputHelper)
    {
    }

    [Fact]
    public async Task Process_RequestUri_ExpectAuthorizeResponseWithAuthorizationCode()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var processor = serviceProvider.GetRequiredService<IRequestProcessor<AuthorizeValidatedRequest, AuthorizeResponse>>();

        var subjectIdentifier = new SubjectIdentifier();
        var session = new Session(subjectIdentifier);
        var client = new Client("web-app", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60)
        {
            AuthorizationCodeExpiration = 60
        };
        var authorizeMessage = new AuthorizeMessage("value", DateTime.Now.AddSeconds(60), client);
        var levelOfAssurance = await GetAuthenticationContextReference(LevelOfAssuranceLow);
        var authorizationGrant = new AuthorizationCodeGrant(session, client, subjectIdentifier.Id, levelOfAssurance);
        await AddEntity(authorizationGrant);
        await AddEntity(authorizeMessage);

        var openIdScope = await GetScope(ScopeConstants.OpenId);
        var scopeConsent = new ScopeConsent(subjectIdentifier, client, openIdScope);
        await AddEntity(scopeConsent);

        var weatherClient = new Client("web-app", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60)
        {
            ClientUri = "https://weather.authserver.dk"
        };
        weatherClient.Scopes.Add(await GetScope(ScopeConstants.OpenId));
        await AddEntity(weatherClient);

        var proofKey = ProofKeyGenerator.GetProofKeyForCodeExchange();
        var request = new AuthorizeValidatedRequest
        {
            RequestUri = $"{RequestUriConstants.RequestUriPrefix}{authorizeMessage.Reference}",
            ClientId = client.Id,
            CodeChallenge = proofKey.CodeChallenge,
            CodeChallengeMethod = proofKey.CodeChallengeMethod,
            Nonce = CryptographyHelper.GetRandomString(16),
            ResponseType = ResponseTypeConstants.Code,
            AuthorizationGrantId = authorizationGrant.Id,
            Scope = [ScopeConstants.OpenId],
            Resource = [weatherClient.ClientUri!]
        };

        // Act
        var authorizeResponse = await processor.Process(request, CancellationToken.None);
        await SaveChangesAsync();

        // Assert
        Assert.NotNull(authorizeMessage.RedeemedAt);
        Assert.NotNull(authorizeResponse);
        Assert.NotNull(authorizeResponse.AuthorizationCode);
        Assert.Single(authorizationGrant.Nonces);
        Assert.Single(authorizationGrant.AuthorizationCodes);
        Assert.Equal(authorizeResponse.AuthorizationCode, authorizationGrant.AuthorizationCodes.Single().RawValue);
        Assert.Single(authorizationGrant.AuthorizationGrantConsents);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(GrantManagementActionConstants.Create)]
    [InlineData(GrantManagementActionConstants.Replace)]
    [InlineData(GrantManagementActionConstants.Merge)]
    public async Task Process_GrantManagement_ExpectAuthorizeResponseWithAuthorizationCode(string? grantManagementAction)
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var processor = serviceProvider.GetRequiredService<IRequestProcessor<AuthorizeValidatedRequest, AuthorizeResponse>>();

        var subjectIdentifier = new SubjectIdentifier();
        var session = new Session(subjectIdentifier);
        var client = new Client("web-app", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60)
        {
            AuthorizationCodeExpiration = 60
        };
        var levelOfAssurance = await GetAuthenticationContextReference(LevelOfAssuranceLow);
        var authorizationGrant = new AuthorizationCodeGrant(session, client, subjectIdentifier.Id, levelOfAssurance);
        await AddEntity(authorizationGrant);

        var scopeConsent = new ScopeConsent(subjectIdentifier, client, await GetScope(ScopeConstants.OpenId));
        await AddEntity(scopeConsent);

        var authorizationDetailTypeConsent = new AuthorizationDetailTypeConsent(subjectIdentifier, client, await GetAuthorizationDetailType(AuthorizationDetailTypeConstants.OpenId));
        await AddEntity(authorizationDetailTypeConsent);

        var weatherClient = new Client("web-app", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60)
        {
            ClientUri = "https://weather.authserver.dk"
        };
        weatherClient.Scopes.Add(await GetScope(ScopeConstants.OpenId));
        await AddEntity(weatherClient);

        var proofKey = ProofKeyGenerator.GetProofKeyForCodeExchange();

        var authorizationDetails = GetAuthorizationDetails([
            new AuthorizationDetailDto
            {
                Type = AuthorizationDetailTypeConstants.OpenId,
                Locations = [weatherClient.ClientUri!]
            }
        ]);

        var request = new AuthorizeValidatedRequest
        {
            ClientId = client.Id,
            CodeChallenge = proofKey.CodeChallenge,
            CodeChallengeMethod = proofKey.CodeChallengeMethod,
            Nonce = CryptographyHelper.GetRandomString(16),
            AuthorizationGrantId = authorizationGrant.Id,
            Scope = [ScopeConstants.OpenId],
            AuthorizationDetails = authorizationDetails.RawJson.GetRawText(),
            ResponseType = ResponseTypeConstants.Code,
            Resource = [weatherClient.ClientUri!],
            GrantManagementAction = grantManagementAction,
            DPoPJkt = CryptographyHelper.GetRandomString(16)
        };

        // Act
        var authorizeResponse = await processor.Process(request, CancellationToken.None);
        await SaveChangesAsync();

        // Assert
        Assert.NotNull(authorizeResponse);
        Assert.NotNull(authorizeResponse.AuthorizationCode);
        Assert.Single(authorizationGrant.Nonces);
        Assert.Single(authorizationGrant.AuthorizationCodes);
        Assert.Equal(authorizeResponse.AuthorizationCode, authorizationGrant.AuthorizationCodes.Single().RawValue);
        Assert.Equal(2, authorizationGrant.AuthorizationGrantConsents.Count);
        Assert.Single(authorizationGrant.AuthorizationGrantConsents, x => x.ConsentType == ConsentType.Scope);
        Assert.Single(authorizationGrant.AuthorizationGrantConsents, x => x.ConsentType == ConsentType.AuthorizationDetailType);
    }

    [Fact]
    public async Task Process_ResponseTypeNone_ExpectAuthorizeResponseWithoutAuthorizationCode()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var processor = serviceProvider.GetRequiredService<IRequestProcessor<AuthorizeValidatedRequest, AuthorizeResponse>>();

        var subjectIdentifier = new SubjectIdentifier();
        var session = new Session(subjectIdentifier);
        var client = new Client("web-app", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60)
        {
            AuthorizationCodeExpiration = 60
        };
        var levelOfAssurance = await GetAuthenticationContextReference(LevelOfAssuranceLow);
        var authorizationGrant = new AuthorizationCodeGrant(session, client, subjectIdentifier.Id, levelOfAssurance);
        await AddEntity(authorizationGrant);

        var openIdScope = await GetScope(ScopeConstants.OpenId);
        var scopeConsent = new ScopeConsent(subjectIdentifier, client, openIdScope);
        await AddEntity(scopeConsent);

        var weatherClient = new Client("web-app", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60)
        {
            ClientUri = "https://weather.authserver.dk"
        };
        weatherClient.Scopes.Add(await GetScope(ScopeConstants.OpenId));
        await AddEntity(weatherClient);

        var request = new AuthorizeValidatedRequest
        {
            ClientId = client.Id,
            AuthorizationGrantId = authorizationGrant.Id,
            Scope = [ScopeConstants.OpenId],
            ResponseType = ResponseTypeConstants.None,
            Resource = ["https://weather.authserver.dk"],
        };

        // Act
        var authorizeResponse = await processor.Process(request, CancellationToken.None);
        await SaveChangesAsync();

        // Assert
        Assert.NotNull(authorizeResponse);
        Assert.Null(authorizeResponse.AuthorizationCode);
        Assert.Empty(authorizationGrant.Nonces);
        Assert.Empty(authorizationGrant.AuthorizationCodes);
        Assert.Single(authorizationGrant.AuthorizationGrantConsents);
    }
}