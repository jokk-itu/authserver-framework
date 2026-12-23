using System.Text.Json;
using AuthServer.Authorization.Abstractions;
using AuthServer.Authorization.Models;
using AuthServer.Codes;
using AuthServer.Codes.Abstractions;
using AuthServer.Constants;
using AuthServer.Core.Abstractions;
using AuthServer.Entities;
using AuthServer.Helpers;
using AuthServer.Repositories.Abstractions;
using AuthServer.Repositories.Models;

namespace AuthServer.Authorize;

internal class AuthorizeRequestProcessor : IRequestProcessor<AuthorizeValidatedRequest, AuthorizeResponse>
{
    private readonly ICodeEncoder<EncodedAuthorizationCode> _authorizationCodeEncoder;
    private readonly IAuthorizationGrantRepository _authorizationGrantRepository;
    private readonly IClientRepository _clientRepository;
    private readonly IConsentRepository _consentGrantRepository;
    private readonly IAuthorizationDetailsParser _authorizationDetailsParser;

    public AuthorizeRequestProcessor(
        ICodeEncoder<EncodedAuthorizationCode> authorizationCodeEncoder,
        IAuthorizationGrantRepository authorizationGrantRepository,
        IClientRepository clientRepository,
        IConsentRepository consentGrantRepository,
        IAuthorizationDetailsParser authorizationDetailsParser)
    {
        _authorizationCodeEncoder = authorizationCodeEncoder;
        _authorizationGrantRepository = authorizationGrantRepository;
        _clientRepository = clientRepository;
        _consentGrantRepository = consentGrantRepository;
        _authorizationDetailsParser = authorizationDetailsParser;
    }

    public async Task<AuthorizeResponse> Process(AuthorizeValidatedRequest request, CancellationToken cancellationToken)
    {
        if (request.RequestUri is not null)
        {
            var isPushedRequest = request.RequestUri.StartsWith(RequestUriConstants.RequestUriPrefix);
            if (isPushedRequest)
            {
                var reference = request.RequestUri[RequestUriConstants.RequestUriPrefix.Length..];
                await _clientRepository.RedeemAuthorizeMessage(reference, cancellationToken);
            }
        }

        var authorizationCodeGrant =
            (await _authorizationGrantRepository.GetActiveAuthorizationCodeGrant(request.AuthorizationGrantId,
                cancellationToken))!;

        var authorizationGrantConsentDto = new AuthorizationGrantConsentDto
        {
            AuthorizationGrantId = request.AuthorizationGrantId,
            Scopes = request.Scope,
            Resources = request.Resource,
            AuthorizationDetails = request.AuthorizationDetails is null
                ? new List<AuthorizationDetailDto>()
                : _authorizationDetailsParser.ParseAuthorizationDetails(request.AuthorizationDetails).AuthorizationDetails
        };

        if (string.IsNullOrEmpty(request.GrantManagementAction) ||
            request.GrantManagementAction == GrantManagementActionConstants.Create)
        {
            await _consentGrantRepository.CreateGrantConsent(authorizationGrantConsentDto, cancellationToken);
        }
        else if (request.GrantManagementAction == GrantManagementActionConstants.Merge)
        {
            await _consentGrantRepository.MergeGrantConsent(authorizationGrantConsentDto, cancellationToken);
        }
        else if (request.GrantManagementAction == GrantManagementActionConstants.Replace)
        {
            await _consentGrantRepository.ReplaceGrantConsent(authorizationGrantConsentDto, cancellationToken);
        }

        if (request.ResponseType == ResponseTypeConstants.Code)
        {
            return new AuthorizeResponse
            {
                AuthorizationCode = GetAuthorizationCode(
                    request,
                    authorizationCodeGrant,
                    authorizationGrantConsentDto.AuthorizationDetails)
            };
        }

        return new AuthorizeResponse();
    }

    private string GetAuthorizationCode(AuthorizeValidatedRequest request,
        AuthorizationCodeGrant authorizationCodeGrant,
        IReadOnlyCollection<AuthorizationDetailDto> authorizationDetails)
    {
        var codeExpiration = authorizationCodeGrant.Client.AuthorizationCodeExpiration!.Value;
        var authorizationCode = new AuthorizationCode(authorizationCodeGrant, codeExpiration);
        var nonce = new AuthorizationGrantNonce(request.Nonce!, request.Nonce!.Sha256(), authorizationCodeGrant);

        authorizationCodeGrant.AuthorizationCodes.Add(authorizationCode);
        authorizationCodeGrant.Nonces.Add(nonce);

        var encodedAuthorizationCode = _authorizationCodeEncoder.Encode(
            new EncodedAuthorizationCode
            {
                AuthorizationGrantId = authorizationCodeGrant.Id,
                AuthorizationCodeId = authorizationCode.Id,
                Scope = request.Scope,
                Resource = request.Resource,
                RedirectUri = request.RedirectUri,
                DPoPJkt = request.DPoPJkt,
                AuthorizationDetails = authorizationDetails,
                CodeChallenge = request.CodeChallenge!,
                CodeChallengeMethod = request.CodeChallengeMethod!
            });

        authorizationCode.SetRawValue(encodedAuthorizationCode);

        return encodedAuthorizationCode;
    }
}