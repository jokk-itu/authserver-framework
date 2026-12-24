namespace AuthServer.Constants;

/// <summary>
/// https://www.iana.org/assignments/jose
/// </summary>
public static class JweEncConstants
{
    public const string Aes128CbcHmacSha256 = "A128CBC-HS256";
    public const string Aes192CbcHmacSha384 = "A192CBC-HS384";
    public const string Aes256CbcHmacSha512 = "A256CBC-HS512";

    public static readonly string[] EncValues = [Aes128CbcHmacSha256, Aes192CbcHmacSha384, Aes256CbcHmacSha512];
}