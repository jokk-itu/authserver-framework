using AuthServer.Constants;
using AuthServer.Extensions;
using Microsoft.Extensions.Options;
using static AuthServer.Options.ValidateDiscoveryDocumentOptionsErrorMessage;

namespace AuthServer.Options;

internal class ValidateDiscoveryDocumentOptions : IValidateOptions<DiscoveryDocument>
{
    public ValidateOptionsResult Validate(string? name, DiscoveryDocument options)
    {
        if (string.IsNullOrEmpty(options.Issuer))
        {
            return ValidateOptionsResult.Fail(InvalidIssuer);
        }

        if (!Uri.IsWellFormedUriString(options.Issuer, UriKind.Absolute))
        {
            return ValidateOptionsResult.Fail(InvalidUriIssuer);
        }

        if (!string.IsNullOrEmpty(options.ServiceDocumentation) && !Uri.IsWellFormedUriString(options.ServiceDocumentation, UriKind.Absolute))
        {
            return ValidateOptionsResult.Fail(InvalidUriServiceDocumentation);
        }

        if (!string.IsNullOrEmpty(options.OpPolicyUri) && !Uri.IsWellFormedUriString(options.OpPolicyUri, UriKind.Absolute))
        {
            return ValidateOptionsResult.Fail(InvalidOpPolicyUri);
        }

        if (!string.IsNullOrEmpty(options.OpTosUri) && !Uri.IsWellFormedUriString(options.OpTosUri, UriKind.Absolute))
        {
            return ValidateOptionsResult.Fail(InvalidOpTosUri);
        }

        if (options.ClaimsSupported.Count == 0)
        {
            return ValidateOptionsResult.Fail(InvalidClaimsSupported);
        }

        if (options.ScopesSupported.Count == 0)
        {
            return ValidateOptionsResult.Fail(InvalidScopesSupported);
        }

        if (options.GrantManagementActionsSupported.IsNotSubset(GrantManagementActionConstants.GrantManagementActions))
        {
            return ValidateOptionsResult.Fail(InvalidGrantManagementActionsSupported);
        }

        var tokenEndpointAuthValidation = ValidateTokenEndpointAuth(options);
        if (tokenEndpointAuthValidation != ValidateOptionsResult.Success)
        {
            return tokenEndpointAuthValidation;
        }

        var idTokenValidation = ValidateIdToken(options);
        if (idTokenValidation != ValidateOptionsResult.Success)
        {
            return idTokenValidation;
        }

        var userinfoValidation = ValidateUserinfo(options);
        if (userinfoValidation != ValidateOptionsResult.Success)
        {
            return userinfoValidation;
        }

        var requestObjectValidation = ValidateRequestObject(options);
        if (requestObjectValidation != ValidateOptionsResult.Success)
        {
            return requestObjectValidation;
        }

        if (options.RevocationEndpointAuthSigningAlgValuesSupported.Count != 0 && options.RevocationEndpointAuthSigningAlgValuesSupported.IsNotSubset(JwsAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidRevocationEndpointAuthSigningAlgValuesSupported);
        }

        if (options.IntrospectionEndpointAuthSigningAlgValuesSupported.Count != 0 && options.IntrospectionEndpointAuthSigningAlgValuesSupported.IsNotSubset(JwsAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidIntrospectionEndpointAuthSigningAlgValuesSupported);
        }

        if (options.DPoPSigningAlgValuesSupported.Count != 0 && options.DPoPSigningAlgValuesSupported.IsNotSubset(JwsAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidDPoPSigningAlgValuesSupported);
        }

		return ValidateOptionsResult.Success;
    }

    private static ValidateOptionsResult ValidateTokenEndpointAuth(DiscoveryDocument options)
    {
        if (options.TokenEndpointAuthSigningAlgValuesSupported.Count != 0 && options.TokenEndpointAuthSigningAlgValuesSupported.IsNotSubset(JwsAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidTokenEndpointAuthSigningAlgValuesSupported);
        }

        if (options.TokenEndpointAuthEncryptionAlgValuesSupported.Count != 0 && options.TokenEndpointAuthEncryptionAlgValuesSupported.IsNotSubset(JweAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidTokenEndpointAuthEncryptionAlgValuesSupported);
        }

        if (options.TokenEndpointAuthEncryptionEncValuesSupported.Count != 0 && options.TokenEndpointAuthEncryptionEncValuesSupported.IsNotSubset(JweEncConstants.EncValues))
        {
            return ValidateOptionsResult.Fail(InvalidTokenEndpointAuthEncryptionEncValuesSupported);
        }

        return ValidateOptionsResult.Success;
    }

    private static ValidateOptionsResult ValidateIdToken(DiscoveryDocument options)
    {
        if (options.IdTokenSigningAlgValuesSupported.Count != 0 && options.IdTokenSigningAlgValuesSupported.IsNotSubset(JwsAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidIdTokenSigningAlgValuesSupported);
        }

        if (options.IdTokenEncryptionAlgValuesSupported.Count != 0 && options.IdTokenEncryptionAlgValuesSupported.IsNotSubset(JweAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidIdTokenEncryptionAlgValuesSupported);
        }

        if (options.IdTokenEncryptionEncValuesSupported.Count != 0 && options.IdTokenEncryptionEncValuesSupported.IsNotSubset(JweEncConstants.EncValues))
        {
            return ValidateOptionsResult.Fail(InvalidIdTokenEncryptionEncValuesSupported);
        }

        return ValidateOptionsResult.Success;
    }

    private static ValidateOptionsResult ValidateUserinfo(DiscoveryDocument options)
    {
        if (options.UserinfoSigningAlgValuesSupported.Count != 0 && options.UserinfoSigningAlgValuesSupported.IsNotSubset(JwsAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidUserinfoSigningAlgValuesSupported);
        }

        if (options.UserinfoEncryptionAlgValuesSupported.Count != 0 && options.UserinfoEncryptionAlgValuesSupported.IsNotSubset(JweAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidUserinfoEncryptionAlgValuesSupported);
        }

        if (options.UserinfoEncryptionEncValuesSupported.Count != 0 && options.UserinfoEncryptionEncValuesSupported.IsNotSubset(JweEncConstants.EncValues))
        {
            return ValidateOptionsResult.Fail(InvalidUserinfoEncryptionEncValuesSupported);
        }

        return ValidateOptionsResult.Success;
    }

    private static ValidateOptionsResult ValidateRequestObject(DiscoveryDocument options)
    {
        if (options.RequestObjectSigningAlgValuesSupported.Count != 0 && options.RequestObjectSigningAlgValuesSupported.IsNotSubset(JwsAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidRequestObjectSigningAlgValuesSupported);
        }

        if (options.RequestObjectEncryptionAlgValuesSupported.Count != 0 && options.RequestObjectEncryptionAlgValuesSupported.IsNotSubset(JweAlgConstants.AlgValues))
        {
            return ValidateOptionsResult.Fail(InvalidRequestObjectEncryptionAlgValuesSupported);
        }

        if (options.RequestObjectEncryptionEncValuesSupported.Count != 0 && options.RequestObjectEncryptionEncValuesSupported.IsNotSubset(JweEncConstants.EncValues))
        {
            return ValidateOptionsResult.Fail(InvalidRequestObjectEncryptionEncValuesSupported);
        }

        return ValidateOptionsResult.Success;
    }
}