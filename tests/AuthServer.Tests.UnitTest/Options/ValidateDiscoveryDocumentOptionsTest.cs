using AuthServer.Constants;
using AuthServer.Options;
using Xunit.Abstractions;
using static AuthServer.Options.ValidateDiscoveryDocumentOptionsErrorMessage;

namespace AuthServer.Tests.UnitTest.Options;

public class ValidateDiscoveryDocumentOptionsTest : BaseUnitTest
{
    public ValidateDiscoveryDocumentOptionsTest(ITestOutputHelper outputHelper)
        : base(outputHelper)
    {
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Validate_IssuerNotProvided_ExpectFail(string? issuer)
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
#pragma warning disable CS8601 // Possible null reference assignment.
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = issuer
        };
#pragma warning restore CS8601 // Possible null reference assignment.

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidIssuer, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUriIssuer_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "invalid_uri"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUriIssuer, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUriServiceDocumentation_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ServiceDocumentation = "invalid_uri"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUriServiceDocumentation, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUriOpPolicyUri_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            OpPolicyUri = "invalid_uri"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidOpPolicyUri, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUriOpTosUri_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            OpTosUri = "invalid_uri"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidOpTosUri, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_EmptyClaimsSupported_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidClaimsSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_EmptyScopesSupported_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidScopesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidGrantManagementActionsSupported_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = ["invalid_grant_management_action"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidGrantManagementActionsSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidTokenEndpointAuthSigningAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            TokenEndpointAuthSigningAlgValuesSupported = ["invalid_signing_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidTokenEndpointAuthSigningAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidTokenEndpointAuthEncryptionAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            TokenEndpointAuthEncryptionAlgValuesSupported = ["invalid_encryption_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidTokenEndpointAuthEncryptionAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidTokenEndpointAuthEncryptionEncValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            TokenEndpointAuthEncryptionEncValuesSupported = ["invalid_encoding_enc"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidTokenEndpointAuthEncryptionEncValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidIdTokenSigningAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            IdTokenSigningAlgValuesSupported = ["invalid_signing_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidIdTokenSigningAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidIdTokenEncryptionAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            IdTokenEncryptionAlgValuesSupported = ["invalid_encryption_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidIdTokenEncryptionAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidIdTokenEncryptionEncValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            IdTokenEncryptionEncValuesSupported = ["invalid_encoding_enc"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidIdTokenEncryptionEncValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUserinfoSigningAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            UserinfoSigningAlgValuesSupported = ["invalid_signing_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUserinfoSigningAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUserinfoEncryptionAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            UserinfoEncryptionAlgValuesSupported = ["invalid_encryption_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUserinfoEncryptionAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUserinfoEncryptionEncValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            UserinfoEncryptionEncValuesSupported = ["invalid_encryption_enc"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUserinfoEncryptionEncValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidRequestObjectSigningAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            RequestObjectSigningAlgValuesSupported = ["invalid_signing_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidRequestObjectSigningAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidRequestObjectEncryptionAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            RequestObjectEncryptionAlgValuesSupported = ["invalid_encryption_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidRequestObjectEncryptionAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidRequestObjectEncryptionEncValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            RequestObjectEncryptionEncValuesSupported = ["invalid_encryption_enc"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidRequestObjectEncryptionEncValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidRevocationSigningAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            RevocationEndpointAuthSigningAlgValuesSupported = ["invalid_signing_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidRevocationEndpointAuthSigningAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidIntrospectionSigningAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            IntrospectionEndpointAuthSigningAlgValuesSupported = ["invalid_signing_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidIntrospectionEndpointAuthSigningAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidDPoPSigningAlgValues_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            DPoPSigningAlgValuesSupported = ["invalid_signing_alg"]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidDPoPSigningAlgValuesSupported, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_Valid_ExpectSucceeded()
    {
        // Arrange
        var validateOptions = new ValidateDiscoveryDocumentOptions();
        var discoveryDocument = new DiscoveryDocument
        {
            Issuer = "https://idp.authserver.dk",
            ServiceDocumentation = "https://authserver.dk",
            OpPolicyUri = "https://idp.authserver.dk/policy",
            OpTosUri = "https://idp.authserver.dk/tos",
            ClaimsSupported = [ClaimNameConstants.Name],
            ScopesSupported = [ScopeConstants.OpenId],
            GrantManagementActionsSupported = [GrantManagementActionConstants.Create],
            TokenEndpointAuthSigningAlgValuesSupported = [JwsAlgConstants.RsaSha256],
            TokenEndpointAuthEncryptionAlgValuesSupported = [JweAlgConstants.RsaOAEP],
            TokenEndpointAuthEncryptionEncValuesSupported = [JweEncConstants.Aes128CbcHmacSha256],
            IdTokenSigningAlgValuesSupported = [JwsAlgConstants.RsaSha256],
            IdTokenEncryptionAlgValuesSupported = [JweAlgConstants.RsaOAEP],
            IdTokenEncryptionEncValuesSupported = [JweEncConstants.Aes128CbcHmacSha256],
            UserinfoSigningAlgValuesSupported = [JwsAlgConstants.RsaSha256],
            UserinfoEncryptionAlgValuesSupported = [JweAlgConstants.RsaOAEP],
            UserinfoEncryptionEncValuesSupported = [JweEncConstants.Aes128CbcHmacSha256],
            RequestObjectSigningAlgValuesSupported = [JwsAlgConstants.RsaSha256],
            RequestObjectEncryptionAlgValuesSupported = [JweAlgConstants.RsaOAEP],
            RequestObjectEncryptionEncValuesSupported = [JweEncConstants.Aes128CbcHmacSha256],
            RevocationEndpointAuthSigningAlgValuesSupported = [JwsAlgConstants.RsaSha256],
            IntrospectionEndpointAuthSigningAlgValuesSupported = [JwsAlgConstants.RsaSha256],
            DPoPSigningAlgValuesSupported = [JwsAlgConstants.RsaSha256]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, discoveryDocument);

        // Assert
        Assert.False(validationOptionsResult.Failed);
    }
}