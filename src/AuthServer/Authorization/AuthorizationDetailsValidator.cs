using AuthServer.Authorization.Abstractions;
using AuthServer.Authorization.Models;
using AuthServer.Cache.Abstractions;
using System.Text.Json;
using AuthServer.Extensions;
using AuthServer.Repositories.Abstractions;
using Microsoft.Extensions.Logging;

namespace AuthServer.Authorization;

internal class AuthorizationDetailsValidator : IAuthorizationDetailsValidator, IAuthorizationDetailsParser
{
    private readonly IExtendedAuthorizationDetailValidator? _extendedAuthorizationDetailValidator;
    private readonly ICachedClientStore _cachedClientStore;
    private readonly IClientRepository _clientRepository;
    private readonly ILogger<AuthorizationDetailsValidator> _logger;

    public AuthorizationDetailsValidator(
        ICachedClientStore cachedClientStore,
        IClientRepository clientRepository,
        ILogger<AuthorizationDetailsValidator> logger,
        IExtendedAuthorizationDetailValidator? extendedAuthorizationDetailValidator = null)
    {
        _extendedAuthorizationDetailValidator = extendedAuthorizationDetailValidator;
        _cachedClientStore = cachedClientStore;
        _clientRepository = clientRepository;
        _logger = logger;
    }

    public async Task<AuthorizationDetailsValidationResult> ValidateAuthorizationDetails(string? authorizationDetails, string clientId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(authorizationDetails))
        {
            return new AuthorizationDetailsValidationResult();
        }

        if (_extendedAuthorizationDetailValidator is null)
        {
            return new AuthorizationDetailsValidationResult
            {
                Error = AuthorizationDetailsError.NotSupported
            };
        }

        var authorizationDetailsDto = TryParseAuthorizationDetails(authorizationDetails);
        if (authorizationDetailsDto is null)
        {
            return new AuthorizationDetailsValidationResult
            {
                Error = AuthorizationDetailsError.Invalid
            };
        }

        var types = authorizationDetailsDto.AuthorizationDetails
            .GroupBy(x => x.Type)
            .ToDictionary(
                x => x.Key,
                x => x.SelectMany(y => y.Locations).ToList());

        var cachedClient = await _cachedClientStore.Get(clientId, cancellationToken);
        if (cachedClient.AuthorizationDetailTypes.IsDisjoint(types.Select(x => x.Key)))
        {
            return new AuthorizationDetailsValidationResult
            {
                Error = AuthorizationDetailsError.NotAuthorizedForClient
            };
        }

        foreach (var type in types)
        {
            var areResourcesAuthorizedForType = await _clientRepository.AreResourcesAuthorizedForAuthorizationDetailType(type.Value, type.Key, cancellationToken);
            if (!areResourcesAuthorizedForType)
            {
                return new AuthorizationDetailsValidationResult
                {
                    Error = AuthorizationDetailsError.NotAuthorizedForResource
                };
            }
        }

        foreach (var authorizationDetailDto in authorizationDetailsDto.AuthorizationDetails)
        {
            var isAuthorizationDetailDtoValid = await _extendedAuthorizationDetailValidator.ValidateAuthorizationDetail(authorizationDetailDto.RawJson, cancellationToken);
            if (!isAuthorizationDetailDtoValid)
            {
                return new AuthorizationDetailsValidationResult
                {
                    Error = AuthorizationDetailsError.Invalid
                };
            }
        }

        return new AuthorizationDetailsValidationResult
        {
            AuthorizationDetails = authorizationDetailsDto
        };
    }

    public AuthorizationDetailsDto ParseAuthorizationDetails(string authorizationDetails)
    {
        using var document = JsonDocument.Parse(authorizationDetails);
        var parsedAuthorizationDetails = document.RootElement
            .EnumerateArray()
            .Select(x =>
            {
                var parsedAuthorizationDetail = x.Deserialize<AuthorizationDetailDto>() ?? throw new InvalidOperationException();
                parsedAuthorizationDetail.RawJson = x.Clone();
                return parsedAuthorizationDetail;
            })
            .ToList();

        return new AuthorizationDetailsDto
        {
            AuthorizationDetails = parsedAuthorizationDetails,
            RawJson = document.RootElement.Clone()
        };
    }

    private AuthorizationDetailsDto? TryParseAuthorizationDetails(string authorizationDetails)
    {
        try
        {
            return ParseAuthorizationDetails(authorizationDetails);
        }
        catch (Exception e)
        {
            _logger.LogDebug(
                e,
                "Invalid authorization_details {AuthorizationDetails} provided",
                authorizationDetails);

            return null;
        }
    }
}