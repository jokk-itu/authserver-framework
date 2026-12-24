namespace AuthServer.Options;

internal static class ValidateUserInteractionOptionsErrorMessage
{
    public static readonly string InvalidUriLoginUri = $"{nameof(UserInteraction.LoginUri)} is not an absolute well formed uri";
    public static readonly string InvalidUriConsentUri = $"{nameof(UserInteraction.ConsentUri)} is not an absolute well formed uri";
    public static readonly string InvalidUriAccountSelectionUri = $"{nameof(UserInteraction.AccountSelectionUri)} is not an absolute well formed uri";
    public static readonly string InvalidUriLogoutUri = $"{nameof(UserInteraction.LogoutUri)} is not an absolute well formed uri";
    public static readonly string InvalidUriVerificationUri = $"{nameof(UserInteraction.VerificationUri)} is not an absolute well formed uri";
}