using System.Linq.Expressions;
using System.Text.Json;
using AuthServer.Authorization.Abstractions;
using AuthServer.Authorization.Models;
using AuthServer.Entities;
using AuthServer.Enums;
using AuthServer.Tests.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Moq;
using Xunit.Abstractions;

namespace AuthServer.Tests.UnitTest.Authorization;

public class AuthorizationDetailsValidatorTest : BaseUnitTest
{
    public AuthorizationDetailsValidatorTest(ITestOutputHelper outputHelper)
        : base(outputHelper)
    {
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public async Task ValidateAuthorizationDetails_NoGivenAuthorizationDetails_ExpectEmptyResult(string? authorizationDetails)
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IAuthorizationDetailsValidator>();

        // Act
        var validationResult =
            await validator.ValidateAuthorizationDetails(authorizationDetails, "client_id", CancellationToken.None);

        // Assert
        Assert.True(validationResult.IsValid);
        Assert.Null(validationResult.AuthorizationDetails);
    }

    [Fact]
    public async Task ValidateAuthorizationDetails_NullExtendedAuthorizationDetailValidator_ExpectNotSupportedResult()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.RemoveAll<IExtendedAuthorizationDetailValidator>();
        });
        var validator = serviceProvider.GetRequiredService<IAuthorizationDetailsValidator>();

        // Act
        var validationResult = await validator.ValidateAuthorizationDetails("authorization_details", "client_id", CancellationToken.None);

        // Assert
        Assert.False(validationResult.IsValid);
        Assert.Equal(AuthorizationDetailsError.NotSupported, validationResult.Error);
    }

    [Fact]
    public async Task ValidateAuthorizationDetails_InvalidAuthorizationDetails_ExpectInvalidResult()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IAuthorizationDetailsValidator>();

        // Act
        var validationResult = await validator.ValidateAuthorizationDetails("invalid_authorization_details", "client_id", CancellationToken.None);

        // Assert
        Assert.False(validationResult.IsValid);
        Assert.Equal(AuthorizationDetailsError.Invalid, validationResult.Error);
    }

    [Fact]
    public async Task ValidateAuthorizationDetails_ClientIsNotAuthorizedForType_ExpectNotAuthorizedForClientResult()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IAuthorizationDetailsValidator>();

        var client = await GetClient();
        var resource = await GetResource();

        var authorizationDetails = new List<AuthorizationDetailDto>
        {
            new()
            {
                Type = AuthorizationDetailTypeConstants.Profile,
                Locations = [resource.ClientUri!]
            }
        };

        // Act
        var validationResult = await validator.ValidateAuthorizationDetails(
            JsonSerializer.Serialize(authorizationDetails),
            client.Id,
            CancellationToken.None);

        // Assert
        Assert.False(validationResult.IsValid);
        Assert.Equal(AuthorizationDetailsError.NotAuthorizedForClient, validationResult.Error);
    }

    [Fact]
    public async Task ValidateAuthorizationDetails_ResourceIsNotAuthorizedForType_ExpectNotAuthorizedForResourceResult()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IAuthorizationDetailsValidator>();

        var client = await GetClient();
        client.AuthorizationDetailTypes.Add(await GetAuthorizationDetailType(AuthorizationDetailTypeConstants.Profile));
        var resource = await GetResource();

        var authorizationDetails = new List<AuthorizationDetailDto>
        {
            new()
            {
                Type = AuthorizationDetailTypeConstants.Profile,
                Locations = [resource.ClientUri!]
            }
        };

        // Act
        var validationResult = await validator.ValidateAuthorizationDetails(
            JsonSerializer.Serialize(authorizationDetails),
            client.Id,
            CancellationToken.None);

        // Assert
        Assert.False(validationResult.IsValid);
        Assert.Equal(AuthorizationDetailsError.NotAuthorizedForResource, validationResult.Error);
    }

    [Fact]
    public async Task ValidateAuthorizationDetails_InvalidExtendedValidation_ExpectInvalidResult()
    {
        // Arrange
        var extendedAuthorizationDetailValidator = new Mock<IExtendedAuthorizationDetailValidator>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(extendedAuthorizationDetailValidator);
        });
        var validator = serviceProvider.GetRequiredService<IAuthorizationDetailsValidator>();

        var client = await GetClient();
        var resource = await GetResource();

        var authorizationDetails = new List<AuthorizationDetailDto>
        {
            new()
            {
                Type = AuthorizationDetailTypeConstants.OpenId,
                Locations = [resource.ClientUri!]
            }
        };

        extendedAuthorizationDetailValidator
            .Setup(x =>
                x.ValidateAuthorizationDetail(
                    It.IsAny<JsonElement>(),
                    CancellationToken.None))
            .ReturnsAsync(false)
            .Verifiable();

        // Act
        var validationResult = await validator.ValidateAuthorizationDetails(
            JsonSerializer.Serialize(authorizationDetails),
            client.Id,
            CancellationToken.None);

        // Assert
        extendedAuthorizationDetailValidator.Verify();
        Assert.False(validationResult.IsValid);
        Assert.Equal(AuthorizationDetailsError.Invalid, validationResult.Error);
    }

    [Fact]
    public async Task ValidateAuthorizationDetails_ValidAuthorizationDetails_ExpectValidResult()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var validator = serviceProvider.GetRequiredService<IAuthorizationDetailsValidator>();

        var client = await GetClient();
        var resource = await GetResource();

        var authorizationDetails = new List<AuthorizationDetailDto>
        {
            new()
            {
                Type = AuthorizationDetailTypeConstants.OpenId,
                Locations = [resource.ClientUri!]
            }
        };

        // Act
        var validationResult = await validator.ValidateAuthorizationDetails(
            JsonSerializer.Serialize(authorizationDetails),
            client.Id,
            CancellationToken.None);

        // Assert
        Assert.True(validationResult.IsValid);
        Assert.NotNull(validationResult.AuthorizationDetails);
        Assert.Single(validationResult.AuthorizationDetails.AuthorizationDetails);
        Assert.Equal(validationResult.AuthorizationDetails.AuthorizationDetails.Single().Type, authorizationDetails.Single().Type);
    }

    private async Task<Client> GetClient()
    {
        var client = new Client("web-app", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60);
        client.AuthorizationDetailTypes.Add(await GetAuthorizationDetailType(AuthorizationDetailTypeConstants.OpenId));
        await AddEntity(client);

        return client;
    }

    private async Task<Client> GetResource()
    {
        var client = new Client("web-api", ApplicationType.Web, TokenEndpointAuthMethod.ClientSecretBasic, 300, 60)
        {
            ClientUri = "https://weather.authserver.dk"
        };
        client.AuthorizationDetailTypes.Add(await GetAuthorizationDetailType(AuthorizationDetailTypeConstants.OpenId));
        await AddEntity(client);

        return client;
    }
}