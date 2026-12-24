using AuthServer.Options;
using Xunit.Abstractions;
using static AuthServer.Options.ValidateUserInteractionOptionsErrorMessage;

namespace AuthServer.Tests.UnitTest.Options;

public class ValidateUserInteractionOptionsTest : BaseUnitTest
{
    public ValidateUserInteractionOptionsTest(ITestOutputHelper outputHelper)
        : base(outputHelper)
    {
    }

    [Fact]
    public void Validate_InvalidUriLogin_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateUserInteractionOptions();
        var userInteraction = new UserInteraction
        {
            LoginUri = "invalid_uri"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, userInteraction);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUriLoginUri, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUriConsent_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateUserInteractionOptions();
        var userInteraction = new UserInteraction
        {
            ConsentUri = "invalid_uri"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, userInteraction);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUriConsentUri, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUriAccountSelection_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateUserInteractionOptions();
        var userInteraction = new UserInteraction
        {
            AccountSelectionUri = "invalid_uri"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, userInteraction);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUriAccountSelectionUri, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUriLogout_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateUserInteractionOptions();
        var userInteraction = new UserInteraction
        {
            LogoutUri = "invalid_uri"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, userInteraction);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUriLogoutUri, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_InvalidUriVerification_ExpectFail()
    {
        // Arrange
        var validateOptions = new ValidateUserInteractionOptions();
        var userInteraction = new UserInteraction
        {
            VerificationUri = "invalid_uri"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, userInteraction);

        // Assert
        Assert.True(validationOptionsResult.Failed);
        Assert.Equal(InvalidUriVerificationUri, validationOptionsResult.FailureMessage);
    }

    [Fact]
    public void Validate_ValidUris_ExpectSucceeded()
    {
        // Arrange
        var validateOptions = new ValidateUserInteractionOptions();
        var userInteraction = new UserInteraction
        {
            LoginUri = "https://idp.authserver.dk/login",
            ConsentUri = "https://idp.authserver.dk/consent",
            AccountSelectionUri = "https://idp.authserver.dk/select-account",
            LogoutUri = "https://idp.authserver.dk/logout",
            VerificationUri = "https://idp.authserver.dk/verify"
        };

        // Act
        var validationOptionsResult = validateOptions.Validate(null, userInteraction);

        // Assert
        Assert.False(validationOptionsResult.Failed);
    }
}