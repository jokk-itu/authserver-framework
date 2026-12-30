using AuthServer.Authentication.Abstractions;
using AuthServer.Constants;
using AuthServer.Core;
using AuthServer.Enums;
using AuthServer.Extensions;
using AuthServer.Helpers;
using AuthServer.Tests.Core;
using AuthServer.TokenDecoders;
using AuthServer.TokenDecoders.Abstractions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Moq;
using System.Text.Json;
using Xunit.Abstractions;

namespace AuthServer.Tests.UnitTest.TokenDecoders;

public class ClientTokenDecoderTest : BaseUnitTest
{
    public ClientTokenDecoderTest(ITestOutputHelper outputHelper)
        : base(outputHelper)
    {
    }

    [Fact]
    public async Task Read_Jws_ExpectJsonWebToken()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();
        var token = JwtBuilder.GetPrivateKeyJwt(
            "client_id",
            ClientJwkBuilder.GetClientJwks().PrivateJwks,
            ClientTokenAudience.TokenEndpoint);

        // Act
        var jsonWebToken = await tokenDecoder.Read(token);

        // Assert
        Assert.NotNull(jsonWebToken);
    }

    [Fact]
    public async Task Read_Jwe_ExpectJsonWebToken()
    {
        // Arrange
        var serviceProvider = BuildServiceProvider();
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();
        var token = JwtBuilder.GetEncryptedPrivateKeyJwt(
            "client_id",
            ClientJwkBuilder.GetClientJwks().PrivateJwks,
            ClientTokenAudience.TokenEndpoint);

        // Act
        var jsonWebToken = await tokenDecoder.Read(token);

        // Assert
        Assert.NotNull(jsonWebToken);
    }

    [Fact]
    public async Task Validate_JwksWithoutHeader_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services => { services.AddScopedMock(clientJwkService); });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        const string clientId = "client_id";

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
                UseJwkHeaderSignatureValidation = true
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
    }

    [Fact]
    public async Task Validate_JwsWithInvalidJwkHeader_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services => { services.AddScopedMock(clientJwkService); });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        const string clientId = "client_id";

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
            AdditionalHeaderClaims = new Dictionary<string, object>
            {
                { ClaimNameConstants.Jwk, "invalid_jwk" }
            }
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
                UseJwkHeaderSignatureValidation = true
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
    }

    [Fact]
    public async Task Validate_JwsWithPrivateJwkHeader_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services => { services.AddScopedMock(clientJwkService); });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        const string clientId = "client_id";

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
            AdditionalHeaderClaims = new Dictionary<string, object>
            {
                { ClaimNameConstants.Jwk, JsonSerializer.Serialize(signingKey) }
            }
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
                UseJwkHeaderSignatureValidation = true
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JwsWithExpiresAtExceeded_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services => { services.AddScopedMock(clientJwkService); });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(-1),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JwsWithNotBeforeInTheFuture_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services => { services.AddScopedMock(clientJwkService); });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now.AddSeconds(30),
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JwsWithInvalidTokenType_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services => { services.AddScopedMock(clientJwkService); });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = "invalid_token_type"
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JwsWithInvalidIssuer_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services => { services.AddScopedMock(clientJwkService); });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "invalid_issuer",
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JwsWithInvalidAudience_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services => { services.AddScopedMock(clientJwkService); });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = "invalid_audience",
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JwsWithInvalidAlgorithmForVerifyingSignature_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services => { services.AddScopedMock(clientJwkService); });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var clientJwt = JwtBuilder.GetPrivateKeyJwt(clientId, privateJwks.JsonData, ClientTokenAudience.TokenEndpoint);

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = ["invalid_signing_key"],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JweWithInvalidEncodingForDecryption_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var clientJwt = JwtBuilder.GetEncryptedPrivateKeyJwt(clientId, privateJwks.JsonData, ClientTokenAudience.TokenEndpoint);

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [JwsAlgConstants.RsaSha256],
                EncryptionAlgorithm = EncryptionAlg.RsaOAEP.GetDescription(),
                EncryptionEncoding = "invalid_encryption_encoding",
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JweWithInvalidAlgorithmForDecryption_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var clientJwt = JwtBuilder.GetEncryptedPrivateKeyJwt(clientId, privateJwks.JsonData, ClientTokenAudience.TokenEndpoint);

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [JwsAlgConstants.RsaSha256],
                EncryptionAlgorithm = "invalid_encryption_algorithm",
                EncryptionEncoding = JweEncConstants.Aes128CbcHmacSha256,
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JweWithZeroEncryptionKeysRegisteredAtClient_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var clientJwt = JwtBuilder.GetEncryptedPrivateKeyJwt(clientId, privateJwks.JsonData, ClientTokenAudience.TokenEndpoint);

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [JwsAlgConstants.RsaSha256],
                EncryptionAlgorithm = JweAlgConstants.EcdhEsA128KW,
                EncryptionEncoding = JweEncConstants.Aes128CbcHmacSha256,
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JweWithZeroEcdhEncryptionKeysRegisteredAtClient_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks(encryptionAlg: EncryptionAlg.RsaOAEP);
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        clientJwkService
            .Setup(x => x.GetEncryptionKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var clientJwt = JwtBuilder.GetEncryptedPrivateKeyJwt(clientId, privateJwks.JsonData, ClientTokenAudience.TokenEndpoint);

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [JwsAlgConstants.RsaSha256],
                EncryptionAlgorithm = JweAlgConstants.EcdhEsA128KW,
                EncryptionEncoding = JweEncConstants.Aes128CbcHmacSha256,
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JwsWithInvalidSignature_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = JwksDocument.GetSigningKey(SigningAlg.RsaSha256);
        var signingCredentials = new SigningCredentials(signingKey, SigningAlg.RsaSha256.GetDescription());
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [SigningAlg.RsaSha256.GetDescription()],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
        clientJwkService.Verify();
    }

    [Fact]
    public async Task Validate_JweWithInvalidDecryption_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);

        var encryptingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Enc);
        var encryptingCredentials = new EncryptingCredentials(encryptingKey, encryptingKey.Alg, JweEncConstants.Aes128CbcHmacSha256);

        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            EncryptingCredentials = encryptingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
    }

    [Fact]
    public async Task Validate_JwsWithReplay_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var tokenReplayCache = new Mock<ITokenReplayCache>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
            services.AddScopedMock(tokenReplayCache);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        tokenReplayCache
            .Setup(x => x.TryFind(clientJwt))
            .Returns(true);

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
    }

    [Fact]
    public async Task Validate_JwsWithInvalidSubject_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object>{ { Parameter.Subject, "invalid_subject" } },
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
    }

    [Fact]
    public async Task Validate_JweWithInvalidSubject_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);

        var encryptingKey = JwksDocument.GetEncryptionKey(EncryptionAlg.RsaOAEP);
        var encryptingCredentials = new EncryptingCredentials(encryptingKey, JweAlgConstants.RsaOAEP, JweEncConstants.Aes128CbcHmacSha256);

        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object> { { Parameter.Subject, "invalid_subject" } },
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            EncryptingCredentials = encryptingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                EncryptionAlgorithm = EncryptionAlg.RsaOAEP.GetDescription(),
                EncryptionEncoding = EncryptionEnc.Aes128CbcHmacSha256.GetDescription(),
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
    }

    [Fact]
    public async Task Validate_JwsWithNotBeforeMoreThan60SecondsInThePast_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object> { { Parameter.Subject, clientId } },
            Issuer = clientId,
            NotBefore = now.AddSeconds(-120),
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
    }

    [Fact]
    public async Task Validate_JwsWithExpiresAtMoreThan60SecondsInTheFuture_ExpectNull()
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks();
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);
        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object> { { Parameter.Subject, clientId } },
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(120),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.Null(jsonWebToken);
    }

    [Theory]
    [InlineData(SigningAlg.RsaSha256)]
    [InlineData(SigningAlg.RsaSha384)]
    [InlineData(SigningAlg.RsaSha512)]
    [InlineData(SigningAlg.RsaSsaPssSha256)]
    [InlineData(SigningAlg.RsaSsaPssSha384)]
    [InlineData(SigningAlg.RsaSsaPssSha512)]
    [InlineData(SigningAlg.EcdsaSha256)]
    [InlineData(SigningAlg.EcdsaSha384)]
    [InlineData(SigningAlg.EcdsaSha512)]
    [InlineData(SigningAlg.MlDsa44)]
    [InlineData(SigningAlg.MlDsa65)]
    [InlineData(SigningAlg.MlDsa87)]
    public async Task Validate_Jws_ExpectJsonWebToken(SigningAlg signingAlg)
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks(signingAlg);
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);

        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);
        var now = DateTime.UtcNow;

        var claims = MockClaimData.GetData();
        claims.Add(Parameter.Subject, clientId);

        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims,
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.NotNull(jsonWebToken);

        var multipleElements = jsonWebToken.Claims.Where(x => x.Type == MockClaimData.MultipleElementsClaimName).Select(x => x.Value).ToList();
        Assert.Equivalent(MockClaimData.MultipleElementsClaimValue, multipleElements);

        var singleElements = jsonWebToken.Claims.Where(x => x.Type == MockClaimData.SingleElementsClaimName).Select(x => x.Value).ToList();
        Assert.Equivalent(MockClaimData.SingleElementsClaimValue, singleElements);

        var objectClaim = Assert.Single(jsonWebToken.Claims, x => x.Type == MockClaimData.ObjectClaimName);
        Assert.Equal(objectClaim.Value, JsonSerializer.Serialize(MockClaimData.ObjectClaimValue));
    }

    [Theory]
    [InlineData(EncryptionAlg.RsaOAEP, EncryptionEnc.Aes128CbcHmacSha256)]
    [InlineData(EncryptionAlg.RsaOAEP, EncryptionEnc.Aes192CbcHmacSha384)]
    [InlineData(EncryptionAlg.RsaOAEP, EncryptionEnc.Aes256CbcHmacSha512)]
    public async Task Validate_JweWithRsa_ExpectJsonWebToken(EncryptionAlg encryptionAlg, EncryptionEnc encryptionEnc) 
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks(encryptionAlg: encryptionAlg);
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);

        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys)
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);

        var encryptingKey = JwksDocument.GetEncryptionKey(encryptionAlg);
        var encryptingCredentials = new EncryptingCredentials(encryptingKey, encryptionAlg.GetDescription(), encryptionEnc.GetDescription());

        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object> { { Parameter.Subject, clientId } },
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            EncryptingCredentials = encryptingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                EncryptionAlgorithm = encryptionAlg.GetDescription(),
                EncryptionEncoding = encryptionEnc.GetDescription(),
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.NotNull(jsonWebToken);
    }

    [Theory]
    [InlineData(EncryptionAlg.EcdhEsA128KW, EncryptionEnc.Aes128CbcHmacSha256)]
    [InlineData(EncryptionAlg.EcdhEsA192KW, EncryptionEnc.Aes192CbcHmacSha384)]
    [InlineData(EncryptionAlg.EcdhEsA256KW, EncryptionEnc.Aes256CbcHmacSha512)]
    public async Task Validate_JweWithEcdh_ExpectJsonWebToken(EncryptionAlg encryptionAlg, EncryptionEnc encryptionEnc)
    {
        // Arrange
        var clientJwkService = new Mock<IClientJwkService>();
        var serviceProvider = BuildServiceProvider(services =>
        {
            services.AddScopedMock(clientJwkService);
        });
        var tokenDecoder = serviceProvider.GetRequiredService<IClientTokenDecoder>();

        var clientJwks = ClientJwkBuilder.GetClientJwks(encryptionAlg: encryptionAlg);
        var privateJwks = new JsonWebKeySet(clientJwks.PrivateJwks);
        var publicJwks = new JsonWebKeySet(clientJwks.PublicJwks);

        const string clientId = "client_id";
        clientJwkService
            .Setup(x => x.GetSigningKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys.Where(x => x.Use == JsonWebKeyUseNames.Sig))
            .Verifiable();

        clientJwkService
            .Setup(x => x.GetEncryptionKeys(clientId, CancellationToken.None))
            .ReturnsAsync(publicJwks.Keys.Where(x => x.Use == JsonWebKeyUseNames.Enc))
            .Verifiable();

        var signingKey = privateJwks.Keys.First(k => k.Use == JsonWebKeyUseNames.Sig);
        var signingCredentials = new SigningCredentials(signingKey, signingKey.Alg);

        var privateEncryptingKey = TokenHelper.ConvertToEcdsa(privateJwks.Keys.Single(x => x.Alg == encryptionAlg.GetDescription()), true);
        var encryptingCredentials = new EncryptingCredentials(privateEncryptingKey, encryptionAlg.GetDescription(), encryptionEnc.GetDescription())
        {
            KeyExchangePublicKey = JwksDocument.GetEncryptionKey(encryptionAlg)
        };

        var now = DateTime.UtcNow;
        var clientJwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object> { { Parameter.Subject, clientId } },
            Issuer = clientId,
            NotBefore = now,
            Expires = now.AddSeconds(60),
            IssuedAt = now,
            SigningCredentials = signingCredentials,
            EncryptingCredentials = encryptingCredentials,
            Audience = EndpointResolver.TokenEndpoint,
            TokenType = TokenTypeHeaderConstants.PrivateKeyToken
        });

        // Act
        var jsonWebToken = await tokenDecoder.Validate(
            clientJwt,
            new ClientTokenDecodeArguments
            {
                TokenType = TokenTypeHeaderConstants.PrivateKeyToken,
                SigningAlgorithms = [signingKey.Alg],
                EncryptionAlgorithm = encryptionAlg.GetDescription(),
                EncryptionEncoding = encryptionEnc.GetDescription(),
                ClientId = clientId,
                SubjectId = clientId,
                Audience = ClientTokenAudience.TokenEndpoint,
                ValidateLifetime = true,
            },
            CancellationToken.None);

        // Assert
        Assert.NotNull(jsonWebToken);
    }

    private static class MockClaimData
    {
        public const string MultipleElementsClaimName = "MultipleElementsClaimName";
        public const string SingleElementsClaimName = "SingleElementsClaimName";
        public const string ObjectClaimName = "ObjectClaimName";

        public static readonly List<string> MultipleElementsClaimValue = ["value1", "value2"];
        public static readonly List<string> SingleElementsClaimValue = ["value1"];
        public static readonly IDictionary<string, object> ObjectClaimValue = new Dictionary<string, object>
        {
            { "Parameter1", "value1" },
            { "Parameter2", "value2" }
        };

        public static Dictionary<string, object> GetData()
        {
            return new Dictionary<string, object>
            {
                { MultipleElementsClaimName, MultipleElementsClaimValue },
                { SingleElementsClaimName, SingleElementsClaimValue },
                { ObjectClaimName, ObjectClaimValue }
            };
        }
    }
}