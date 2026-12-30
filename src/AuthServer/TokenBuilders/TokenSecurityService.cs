using AuthServer.Authentication.Abstractions;
using AuthServer.Constants;
using AuthServer.Enums;
using AuthServer.Extensions;
using AuthServer.Options;
using AuthServer.TokenBuilders.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthServer.TokenBuilders;

internal class TokenSecurityService : ITokenSecurityService
{
    private readonly IClientJwkService _clientJwkService;
    private readonly IOptionsSnapshot<JwksDocument> _jwksDocumentOptions;

    public TokenSecurityService(
        IClientJwkService clientJwkService,
        IOptionsSnapshot<JwksDocument> jwksDocumentOptions)
    {
        _clientJwkService = clientJwkService;
        _jwksDocumentOptions = jwksDocumentOptions;
    }

    public async Task<EncryptingCredentials?> GetEncryptingCredentials(string clientId, EncryptionAlg encryptionAlg,
        EncryptionEnc encryptionEnc, CancellationToken cancellationToken)
    {
        var encryptionKeys = await _clientJwkService.GetEncryptionKeys(clientId, cancellationToken);
        var encryptionKey = encryptionKeys.FirstOrDefault(x => x.Alg == encryptionAlg.GetDescription());
        if (encryptionKey is null)
        {
            return null;
        }

        var alg = encryptionAlg.GetDescription();
        var enc = encryptionEnc.GetDescription();
        if (!JweAlgConstants.IsEcdhAlgorithm(alg))
        {
            return new EncryptingCredentials(encryptionKey, alg, enc);
        }

        var privateKey = _jwksDocumentOptions.Value.GetEncryptionKey(encryptionAlg);
        return new EncryptingCredentials(privateKey, alg, enc)
        {
            KeyExchangePublicKey = encryptionKey
        };
    }
}