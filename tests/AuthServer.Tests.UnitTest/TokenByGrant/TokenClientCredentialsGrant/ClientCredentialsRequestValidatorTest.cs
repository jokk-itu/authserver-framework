using AuthServer.Authentication.Models;
using AuthServer.Authorization.Abstractions;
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
using Microsoft.Extensions.DependencyInjection.Extensions;
using Moq;
using System.Text.Json;
using Xunit.Abstractions;

namespace AuthServer.Tests.UnitTest.TokenByGrant.TokenClientCredentialsGrant;

public class ClientCredentialsRequestValidatorTest : BaseUnitTest
{
    public ClientCredentialsRequestValidatorTest(ITestOutputHelper outputHelper)
        : base(outputHelper)
    {
    }

    [Fact]
    public async Task Validate_EmptyGrantType_ExpectUnsupportedGrantType()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var request = new TokenRequest();
        
        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.UnsupportedGrantType, processResult);
    }

    [Fact]
    public async Task Validate_EmptyScope_ExpectInvalidScope()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials
        };
        
        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.InvalidScope, processResult);
    }

    [Fact]
    public async Task Validate_EmptyResource_ExpectInvalidResource()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId]
        };
        
        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.InvalidResource, processResult);
    }

    [Fact]
    public async Task Validate_NoClientAuthentication_ExpectMultipleOrNoneClientMethod()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = ["resource"]
        };
        
        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.MultipleOrNoneClientMethod, processResult);
    }

    [Fact]
    public async Task Validate_InvalidClientAuthentication_ExpectInvalidClient()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = ["resource"],
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    "clientId",
                    "clientSecret")
            ]
        };
        
        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.InvalidClient, processResult);
    }

    [Fact]
    public async Task Validate_UnauthorizedForClientCredentials_ExpectUnauthorizedForGrantType()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);
        client.GrantTypes.Clear();

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = ["resource"],
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };
        
        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.UnauthorizedForGrantType, processResult);
    }

    [Fact]
    public async Task Validate_RequireDPoPWithoutDPoPProof_ExpectDPoPRequired()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider
            .GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);
        client.RequireDPoPBoundAccessTokens = true;

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = ["resource"],
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };

        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.DPoPRequired, processResult);
    }

    [Fact]
    public async Task Validate_InvalidDPoP_ExpectInvalidDPoP()
    {
        // Arrange
        var dPoPService = new Mock<IDPoPService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(dPoPService);
        });

        var validator = serviceProvider
            .GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);

        const string dPoP = "invalid_dpop_proof";
        dPoPService
            .Setup(x => x.ValidateDPoP(dPoP, client.Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new DPoPValidationResult
            {
                IsValid = false
            })
            .Verifiable();

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = ["resource"],
            DPoP = dPoP,
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };

        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.InvalidDPoP, processResult);
        dPoPService.Verify();
    }

    [Fact]
    public async Task Validate_MissingNonce_ExpectRenewDPoPNonce()
    {
        // Arrange
        var dPoPService = new Mock<IDPoPService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(dPoPService);
        });

        var validator = serviceProvider
            .GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);

        const string dPoP = "invalid_dpop_proof";
        dPoPService
            .Setup(x => x.ValidateDPoP(dPoP, client.Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new DPoPValidationResult { IsValid = false, RenewDPoPNonce = true })
            .Verifiable();

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = ["resource"],
            DPoP = dPoP,
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };

        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.RenewDPoPNonce(client.Id), processResult);
        dPoPService.Verify();
    }

    [Fact]
    public async Task Validate_UnauthorizedScope_ExpectUnauthorizedForScope()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.Profile],
            Resource = ["resource"],
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };
        
        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.UnauthorizedForScope, processResult);
    }

    [Fact]
    public async Task Validate_ResourceDoesNotExist_ExpectInvalidResource()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = ["resource"],
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };
        
        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.Equal(TokenError.InvalidResource, processResult);
    }

    [Fact]
    public async Task Validate_NotSupportedResult_ExpectNotSupportedAuthorizationDetails()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.RemoveAll<IExtendedAuthorizationDetailValidator>();
        });
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);
        var weatherClient = await GetResource();

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = [weatherClient.ClientUri!],
            AuthorizationDetails = "authorization_details",
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };

        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Arrange
        Assert.False(processResult.IsSuccess);
        Assert.Equal(TokenError.NotSupportedAuthorizationDetails, processResult.Error);
    }

    [Fact]
    public async Task Validate_InvalidJsonResult_ExpectInvalidAuthorizationDetails()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);
        var weatherClient = await GetResource();

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = [weatherClient.ClientUri!],
            AuthorizationDetails = "invalid_authorization_details",
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };

        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Arrange
        Assert.False(processResult.IsSuccess);
        Assert.Equal(TokenError.InvalidAuthorizationDetails, processResult.Error);
    }

    [Fact]
    public async Task Validate_NotAuthorizedForClientResult_ExpectNotAuthorizedForClientAuthorizationDetails()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);
        client.AuthorizationDetailTypes.Clear();
        var weatherClient = await GetResource();

        var authorizationDetails = new List<AuthorizationDetailDto>
        {
            new()
            {
                Type = AuthorizationDetailTypeConstants.Profile,
                Locations = [weatherClient.ClientUri!]
            }
        };

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = [weatherClient.ClientUri!],
            AuthorizationDetails = JsonSerializer.Serialize(authorizationDetails),
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };

        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Arrange
        Assert.False(processResult.IsSuccess);
        Assert.Equal(TokenError.NotAuthorizedForClientAuthorizationDetails, processResult.Error);
    }

    [Fact]
    public async Task Validate_NotAuthorizedForResourceResult_ExpectNotAuthorizedForResourceAuthorizationDetails()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);
        var weatherClient = await GetResource();
        weatherClient.AuthorizationDetailTypes.Clear();
        await SaveChangesAsync();

        var authorizationDetails = new List<AuthorizationDetailDto>
        {
            new()
            {
                Type = AuthorizationDetailTypeConstants.OpenId,
                Locations = [weatherClient.ClientUri!]
            }
        };

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = [ScopeConstants.OpenId],
            Resource = [weatherClient.ClientUri!],
            AuthorizationDetails = JsonSerializer.Serialize(authorizationDetails),
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };

        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Arrange
        Assert.False(processResult.IsSuccess);
        Assert.Equal(TokenError.NotAuthorizedForResourceAuthorizationDetails, processResult.Error);
    }

    [Fact]
    public async Task Validate_ValidatedRequest_ExpectValidatedRequest()
    {
        // Arrange
        var dPoPService = new Mock<IDPoPService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(dPoPService);
        });
        var validator = serviceProvider.GetRequiredService<IRequestValidator<TokenRequest, ClientCredentialsValidatedRequest>>();

        var plainSecret = CryptographyHelper.GetRandomString(32);
        var client = await GetClient(plainSecret);
        var weatherClient = await GetResource();

        const string dPoP = "dpop";
        const string dPoPJkt = "dpop_jkt";
        dPoPService
            .Setup(x => x.ValidateDPoP(dPoP, client.Id, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new DPoPValidationResult
            {
                IsValid = true,
                DPoPJkt = dPoPJkt
            })
            .Verifiable();

        var scope = new[] { ScopeConstants.OpenId };
        var resource = new[] { weatherClient.ClientUri! };

        var authorizationDetails = new List<AuthorizationDetailDto>
        {
            new()
            {
                Type = AuthorizationDetailTypeConstants.OpenId,
                Locations = [weatherClient.ClientUri!]
            }
        };

        var request = new TokenRequest
        {
            GrantType = GrantTypeConstants.ClientCredentials,
            Scope = scope,
            Resource = resource,
            AuthorizationDetails = JsonSerializer.Serialize(authorizationDetails),
            DPoP = dPoP,
            ClientAuthentications = [
                new ClientSecretAuthentication(
                    TokenEndpointAuthMethod.ClientSecretBasic,
                    client.Id,
                    plainSecret)
            ]
        };
        
        // Act
        var processResult = await validator.Validate(request, CancellationToken.None);

        // Assert
        Assert.True(processResult.IsSuccess);
        Assert.Equal(client.Id, processResult.Value!.ClientId);
        Assert.Equal(scope, processResult.Value!.Scope);
        Assert.Equal(resource, processResult.Value!.Resource);

        Assert.NotNull(processResult.Value.AuthorizationDetailsDto);
        var authorizationDetailDto = Assert.Single(processResult.Value.AuthorizationDetailsDto.AuthorizationDetails);
        Assert.Equal(authorizationDetails.Single().Type, authorizationDetailDto.Type);
        Assert.Equivalent(authorizationDetails.Single().Locations, authorizationDetailDto.Locations);

        dPoPService.Verify();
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