using System.Security.Cryptography;
using AuthServer.Enums;
using AuthServer.Options;
using Microsoft.IdentityModel.Tokens;
using Xunit.Abstractions;
using static AuthServer.Options.ValidateJwksDocumentErrorMessage;

namespace AuthServer.Tests.UnitTest.Options;

public class ValidateJwksDocumentOptionsTest : BaseUnitTest
{
    public ValidateJwksDocumentOptionsTest(ITestOutputHelper outputHelper)
        : base(outputHelper)
    {
    }

    [Fact]
    public void Validate_SigningKeysNotProvided_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateJwksDocument();
        var jwksDocument = new JwksDocument();

        // Act
        var validationOptionsResult = validateOptions.Validate(null, jwksDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(MissingSigningKeys, validationOptionsResult.FailureMessage);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Validate_SigningKeysKeyIdNotProvided_ExpectFail(string? keyId)
    {
        // Arrange
        var validateOptions = new ValidateJwksDocument();
        var jwksDocument = new JwksDocument
        {
            SigningKeys =
            [
                new SigningKey(new RsaSecurityKey(RSA.Create(3072))
                {
                    KeyId = keyId
                }, SigningAlg.RsaSha256)
            ]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, jwksDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidSigningKey, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_EncryptionKeysNotProvided_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateJwksDocument();
        var jwksDocument = new JwksDocument
        {
            SigningKeys =
            [
                new SigningKey(new RsaSecurityKey(RSA.Create(3072))
                {
                    KeyId = Guid.NewGuid().ToString()
                }, SigningAlg.RsaSha256)
            ]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, jwksDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(MissingEncryptionKeys, validationOptionsResult.FailureMessage);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Validate_EncryptionKeysKeyIdNotProvided_ExpectFail(string? keyId)
    {
        // Arrange
        var validateOptions = new ValidateJwksDocument();
        var jwksDocument = new JwksDocument
        {
            SigningKeys =
            [
                new SigningKey(new RsaSecurityKey(RSA.Create(3072))
                {
                    KeyId = Guid.NewGuid().ToString()
                }, SigningAlg.RsaSha256)
            ],
            EncryptionKeys =
            [
                new EncryptionKey(new RsaSecurityKey(RSA.Create(3072))
                {
                    KeyId = keyId
                }, EncryptionAlg.RsaOAEP)
            ]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, jwksDocument);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidEncryptionKey, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_ValidKeys_ExpectSucceeded()
    {
        // Arrange
        var validateOptions = new ValidateJwksDocument();
        var jwksDocument = new JwksDocument
        {
            SigningKeys =
            [
                new SigningKey(new RsaSecurityKey(RSA.Create(3072))
                {
                    KeyId = Guid.NewGuid().ToString()
                }, SigningAlg.RsaSha256)
            ],
            EncryptionKeys =
            [
                new EncryptionKey(new RsaSecurityKey(RSA.Create(3072))
                {
                    KeyId = Guid.NewGuid().ToString()
                }, EncryptionAlg.RsaOAEP)
            ]
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, jwksDocument);

        // Assert
        Assert.False(validationOptionsResult.Failed);
    }
}