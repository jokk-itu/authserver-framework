using Microsoft.Extensions.Options;
using static AuthServer.Options.ValidateUserInteractionOptionsErrorMessage;

namespace AuthServer.Options;

public class ValidateUserInteractionOptions : IValidateOptions<UserInteraction>
{
    public ValidateOptionsResult Validate(string? name, UserInteraction options)
    {
        if (!string.IsNullOrEmpty(options.LoginUri) && !Uri.IsWellFormedUriString(options.LoginUri, UriKind.Absolute))
        {
            return ValidateOptionsResult.Fail(InvalidUriLoginUri);
        }

        if (!string.IsNullOrEmpty(options.ConsentUri) && !Uri.IsWellFormedUriString(options.ConsentUri, UriKind.Absolute))
        {
            return ValidateOptionsResult.Fail(InvalidUriConsentUri);
        }

        if (!string.IsNullOrEmpty(options.AccountSelectionUri) && !Uri.IsWellFormedUriString(options.AccountSelectionUri, UriKind.Absolute))
        {
            return ValidateOptionsResult.Fail(InvalidUriAccountSelectionUri);
        }

        if (!string.IsNullOrEmpty(options.LogoutUri) && !Uri.IsWellFormedUriString(options.LogoutUri, UriKind.Absolute))
        {
            return ValidateOptionsResult.Fail(InvalidUriLogoutUri);
        }
        
        if (!string.IsNullOrEmpty(options.VerificationUri) && !Uri.IsWellFormedUriString(options.VerificationUri, UriKind.Absolute))
        {
            return ValidateOptionsResult.Fail(InvalidUriVerificationUri);
        }

        return ValidateOptionsResult.Success;
    }
}