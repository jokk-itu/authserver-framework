namespace AuthServer.Constants;

/// <summary>
/// https://www.iana.org/assignments/jose
/// </summary>
public static class JweAlgConstants
{
    public const string RsaOAEP = "RSA-OAEP";
    public const string EcdhEsA128KW = "ECDH-ES+A128KW";
    public const string EcdhEsA192KW = "ECDH-ES+A192KW";
    public const string EcdhEsA256KW = "ECDH-ES+A256KW";

    public static readonly string[] AlgValues =
        [RsaOAEP, EcdhEsA128KW, EcdhEsA192KW, EcdhEsA256KW];

    private static readonly string[] EcdhAlgorithms = [EcdhEsA128KW, EcdhEsA192KW, EcdhEsA256KW];

    public static bool IsEcdhAlgorithm(string algorithm) => EcdhAlgorithms.Contains(algorithm);
}