using System.ComponentModel;
using AuthServer.Constants;

namespace AuthServer.Enums;

public enum EncryptionAlg
{
    [Description(JweAlgConstants.RsaOAEP)]
    RsaOAEP,

    [Description(JweAlgConstants.EcdhEsA128KW)]
    EcdhEsA128KW,

    [Description(JweAlgConstants.EcdhEsA192KW)]
    EcdhEsA192KW,

    [Description(JweAlgConstants.EcdhEsA256KW)]
    EcdhEsA256KW
}