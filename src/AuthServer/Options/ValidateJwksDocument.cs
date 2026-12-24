using Microsoft.Extensions.Options;
using static AuthServer.Options.ValidateJwksDocumentErrorMessage;

namespace AuthServer.Options;
internal class ValidateJwksDocument : IValidateOptions<JwksDocument>
{
    public ValidateOptionsResult Validate(string? name, JwksDocument options)
    {
        var hasSigningKeys = options.SigningKeys.Count > 0;
        if (!hasSigningKeys)
        {
            return ValidateOptionsResult.Fail(MissingSigningKeys);
        }

        var hasSigningKeyInvalidKeyId = options.SigningKeys.Any(x => string.IsNullOrEmpty(x.Key.KeyId));
        if (hasSigningKeyInvalidKeyId)
        {
            return ValidateOptionsResult.Fail(InvalidSigningKey);
        }

        var hasEncryptionKeys = options.EncryptionKeys.Count > 0;
        if (!hasEncryptionKeys)
        {
            return ValidateOptionsResult.Fail(MissingEncryptionKeys);
        }

        var hasEncryptionKeyInvalidKeyId = options.EncryptionKeys.Any(x => string.IsNullOrEmpty(x.Key.KeyId));
        if (hasEncryptionKeyInvalidKeyId)
        {
            return ValidateOptionsResult.Fail(InvalidEncryptionKey);
        }

        return ValidateOptionsResult.Success;
    }
}
