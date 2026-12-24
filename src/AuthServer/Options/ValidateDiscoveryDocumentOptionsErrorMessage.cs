namespace AuthServer.Options;

internal static class ValidateDiscoveryDocumentOptionsErrorMessage
{
    public static readonly string InvalidIssuer = $"{nameof(DiscoveryDocument.Issuer)} is not specified";

    public static readonly string InvalidUriIssuer = $"{nameof(DiscoveryDocument.Issuer)} is not an absolute well formed uri";

    public static readonly string InvalidUriServiceDocumentation = $"{nameof(DiscoveryDocument.ServiceDocumentation)} is not an absolute well formed uri";

    public static readonly string InvalidOpPolicyUri = $"{nameof(DiscoveryDocument.OpPolicyUri)} is not an absolute well formed uri";

    public static readonly string InvalidOpTosUri = $"{nameof(DiscoveryDocument.OpTosUri)} is not an absolute well formed uri";

    public static readonly string InvalidClaimsSupported = $"{nameof(DiscoveryDocument.ClaimsSupported)} is not specified";

    public static readonly string InvalidScopesSupported = $"{nameof(DiscoveryDocument.ScopesSupported)} is not specified";

    public static readonly string InvalidGrantManagementActionsSupported = $"{nameof(DiscoveryDocument.GrantManagementActionsSupported)} contain unknown values";

    public static readonly string InvalidTokenEndpointAuthSigningAlgValuesSupported = $"{nameof(DiscoveryDocument.TokenEndpointAuthSigningAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidTokenEndpointAuthEncryptionAlgValuesSupported = $"{nameof(DiscoveryDocument.TokenEndpointAuthEncryptionAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidTokenEndpointAuthEncryptionEncValuesSupported = $"{nameof(DiscoveryDocument.TokenEndpointAuthEncryptionEncValuesSupported)} contain unknown values";

    public static readonly string InvalidUserinfoSigningAlgValuesSupported = $"{nameof(DiscoveryDocument.UserinfoSigningAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidUserinfoEncryptionAlgValuesSupported = $"{nameof(DiscoveryDocument.UserinfoEncryptionAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidUserinfoEncryptionEncValuesSupported = $"{nameof(DiscoveryDocument.UserinfoEncryptionEncValuesSupported)} contain unknown values";

    public static readonly string InvalidIdTokenSigningAlgValuesSupported = $"{nameof(DiscoveryDocument.IdTokenSigningAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidIdTokenEncryptionAlgValuesSupported = $"{nameof(DiscoveryDocument.IdTokenEncryptionAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidIdTokenEncryptionEncValuesSupported = $"{nameof(DiscoveryDocument.IdTokenEncryptionEncValuesSupported)} contain unknown values";

    public static readonly string InvalidRequestObjectSigningAlgValuesSupported = $"{nameof(DiscoveryDocument.RequestObjectSigningAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidRequestObjectEncryptionAlgValuesSupported = $"{nameof(DiscoveryDocument.RequestObjectEncryptionAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidRequestObjectEncryptionEncValuesSupported = $"{nameof(DiscoveryDocument.RequestObjectEncryptionEncValuesSupported)} contain unknown values";

    public static readonly string InvalidRevocationEndpointAuthSigningAlgValuesSupported = $"{nameof(DiscoveryDocument.RevocationEndpointAuthSigningAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidIntrospectionEndpointAuthSigningAlgValuesSupported = $"{nameof(DiscoveryDocument.IntrospectionEndpointAuthSigningAlgValuesSupported)} contain unknown values";

    public static readonly string InvalidDPoPSigningAlgValuesSupported = $"{nameof(DiscoveryDocument.DPoPSigningAlgValuesSupported)} contain unknown values";
}