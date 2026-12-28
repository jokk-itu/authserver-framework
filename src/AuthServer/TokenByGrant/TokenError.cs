using AuthServer.Authorization.Models;
using AuthServer.Core;
using AuthServer.Core.Request;

namespace AuthServer.TokenByGrant;

internal static class TokenError
{
    public static readonly ProcessError UnsupportedGrantType =
        new(ErrorCode.UnsupportedGrantType, "grant_type is unsupported", ResultCode.BadRequest);

    public static readonly ProcessError InvalidCodeVerifier =
        new(ErrorCode.InvalidRequest, "code_verifier is invalid", ResultCode.BadRequest);

    public static readonly ProcessError MultipleOrNoneClientMethod = 
        new(ErrorCode.InvalidClient, "multiple or none client authentication methods detected", ResultCode.BadRequest);

    public static readonly ProcessError InvalidClient =
        new(ErrorCode.InvalidClient, "client could not be authenticated", ResultCode.BadRequest);

    public static readonly ProcessError UnauthorizedForGrantType =
        new(ErrorCode.UnauthorizedClient, "client is unauthorized for grant_type", ResultCode.BadRequest);

    public static readonly ProcessError UnauthorizedForScope =
        new(ErrorCode.UnauthorizedClient, "client is unauthorized for scope", ResultCode.BadRequest);

    public static readonly ProcessError InvalidResource =
        new(ErrorCode.InvalidTarget, "resource is invalid", ResultCode.BadRequest);

    public static readonly ProcessError InvalidCode =
        new(ErrorCode.InvalidRequest, "code is invalid", ResultCode.BadRequest);

    public static readonly ProcessError InvalidDeviceCode =
        new(ErrorCode.InvalidRequest, "device_code is invalid", ResultCode.BadRequest);

    public static readonly ProcessError InvalidRefreshToken =
        new(ErrorCode.InvalidRequest, "refresh_token is invalid", ResultCode.BadRequest);

    public static readonly ProcessError InvalidRedirectUri =
        new(ErrorCode.InvalidRequest, "redirect_uri is invalid", ResultCode.BadRequest);

    public static readonly ProcessError InvalidGrant =
        new(ErrorCode.InvalidGrant, "grant is invalid", ResultCode.BadRequest);

    public static readonly ProcessError UnauthorizedForRedirectUri =
        new(ErrorCode.UnauthorizedClient, "client is unauthorized for redirect_uri", ResultCode.BadRequest);

    public static readonly ProcessError ConsentRequired =
        new(ErrorCode.ConsentRequired, "consent is required", ResultCode.BadRequest);

    public static readonly ProcessError ScopeExceedsConsentedScope =
        new(ErrorCode.InvalidScope, "scope exceeds consented scope", ResultCode.BadRequest);

    public static readonly ProcessError ResourceExceedsConsentedResource =
        new(ErrorCode.InvalidTarget, "resource exceeds consented resource", ResultCode.BadRequest);

    public static readonly ProcessError InvalidScope =
        new(ErrorCode.InvalidRequest, "scope is missing", ResultCode.BadRequest);

    public static readonly ProcessError InvalidDPoPJktMatch =
        new(ErrorCode.InvalidDPoPProof, "dpop_jkt does not match jkt of dpop", ResultCode.BadRequest);

    public static readonly ProcessError DPoPRequired =
        new(ErrorCode.InvalidRequest, "client requires dpop or dpop_jkt", ResultCode.BadRequest);

    public static SlowDownProcessError DeviceAuthorizationPending(string deviceCodeId) =>
        new(deviceCodeId, ErrorCode.AuthorizationPending, "device authorization is pending", ResultCode.BadRequest);

    public static readonly ProcessError DeviceAuthorizationDenied =
        new(ErrorCode.AccessDenied, "end-user has denied the request", ResultCode.BadRequest);

    public static readonly ProcessError DeviceCodeExpired =
        new(ErrorCode.ExpiredToken, "device_code has expired", ResultCode.BadRequest);

    public static readonly ProcessError DeviceCodeRedeemed =
        new(ErrorCode.InvalidRequest, "device_code has been redeemed", ResultCode.BadRequest);

    public static SlowDownProcessError DeviceSlowDown(string deviceCodeId) =>
        new(deviceCodeId, ErrorCode.SlowDown, "device authorization is pending", ResultCode.BadRequest);

    public static readonly ProcessError InvalidDPoP =
        new(ErrorCode.InvalidDPoPProof, "dpop is invalid", ResultCode.BadRequest);

    public static ProcessError RenewDPoPNonce(string clientId) =>
        new RenewDPoPNonceProcessError(clientId, ErrorCode.UseDPoPNonce, "dpop does not contain valid nonce", ResultCode.BadRequest);

    public static readonly ProcessError InvalidRequestedTokenType =
        new(ErrorCode.InvalidRequest, "requested_token_type is invalid", ResultCode.BadRequest);

    public static readonly ProcessError InvalidActorTokenAndActorTokenType =
        new(ErrorCode.InvalidRequest, "actor_token and actor_token_type are mutually inclusive", ResultCode.BadRequest);

    public static readonly ProcessError InvalidActorTokenType =
        new(ErrorCode.InvalidRequest, "actor_token_type is invalid", ResultCode.BadRequest);

    public static readonly ProcessError InvalidSubjectToken =
        new(ErrorCode.InvalidRequest, "subject_token is invalid", ResultCode.BadRequest);

    public static readonly ProcessError InvalidSubjectTokenType =
        new(ErrorCode.InvalidRequest, "subject_token_type is invalid", ResultCode.BadRequest);

    public static readonly ProcessError InvalidSubjectTokenForRequestedTokenType =
        new(ErrorCode.InvalidRequest, "requested_token_type requires a subject_token with a grant", ResultCode.BadRequest);

    public static readonly ProcessError InvalidActorToken =
        new(ErrorCode.InvalidRequest, "actor_token is invalid", ResultCode.BadRequest);

    public static readonly ProcessError ActorIsUnauthorizedForSubjectToken =
        new(ErrorCode.InvalidRequest, "actor is not authorized to use subject_token", ResultCode.BadRequest);

    public static readonly ProcessError InvalidDPoPForRequestedTokenType =
        new(ErrorCode.InvalidRequest, "dpop is invalid for requested_token_type", ResultCode.BadRequest);

    public static readonly ProcessError InvalidScopeForIdToken =
        new(ErrorCode.InvalidRequest, "scope is not supported for id_token", ResultCode.BadRequest);

    public static readonly ProcessError InvalidResourceForIdToken =
        new(ErrorCode.InvalidTarget, "resource is not supported for id_token", ResultCode.BadRequest);

    public static readonly ProcessError OfflineAccessScopeRequired =
        new(ErrorCode.InvalidScope, "offline_access scope is required for refresh token", ResultCode.BadRequest);

    public static readonly ProcessError NotSupportedAuthorizationDetails =
        new(ErrorCode.InvalidAuthorizationDetails, "authorization_details is unsupported", ResultCode.BadRequest);

    public static readonly ProcessError InvalidAuthorizationDetails =
        new(ErrorCode.InvalidAuthorizationDetails, "authorization_details are invalid", ResultCode.BadRequest);

    public static readonly ProcessError NotAuthorizedForClientAuthorizationDetails =
        new(ErrorCode.InvalidAuthorizationDetails, "client is not authorized for authorization_details", ResultCode.BadRequest);

    public static readonly ProcessError NotAuthorizedForResourceAuthorizationDetails =
        new(ErrorCode.InvalidAuthorizationDetails, "resource is not authorized for authorization_details", ResultCode.BadRequest);
}