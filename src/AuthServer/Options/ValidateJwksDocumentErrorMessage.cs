namespace AuthServer.Options;

internal static class ValidateJwksDocumentErrorMessage
{
    public const string MissingSigningKeys = "Missing signing keys";
    public const string InvalidSigningKey = "SigningKey has empty KeyId";
    public const string MissingEncryptionKeys = "Missing encryption keys";
    public const string InvalidEncryptionKey = "EncryptionKey has empty KeyId";
}