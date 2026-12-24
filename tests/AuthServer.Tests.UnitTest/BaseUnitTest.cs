using System.Security.Cryptography;
using System.Text.Json;
using AuthServer.Authentication.Abstractions;
using AuthServer.Authorization.Abstractions;
using AuthServer.Authorization.Models;
using AuthServer.Authorize.Abstractions;
using AuthServer.Cache.Abstractions;
using AuthServer.Constants;
using AuthServer.Core;
using AuthServer.Endpoints.Abstractions;
using AuthServer.Entities;
using AuthServer.Enums;
using AuthServer.Extensions;
using AuthServer.Options;
using AuthServer.Tests.Core;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Tokens;
using Xunit.Abstractions;

namespace AuthServer.Tests.UnitTest;

public abstract class BaseUnitTest
{
    private readonly SqliteConnection _connection;
    internal AuthorizationDbContext IdentityContext = null!;

    private readonly RsaSecurityKey RsaSecurityKey = new(RSA.Create(3072))
    {
        KeyId = Guid.NewGuid().ToString()
    };

    private readonly ECDsaSecurityKey ECDsaSecurityKey = new(ECDsa.Create())
    {
        KeyId = Guid.NewGuid().ToString()
    };

    protected ITestOutputHelper OutputHelper;
    protected JwtBuilder JwtBuilder = null!;
    protected DiscoveryDocument DiscoveryDocument = null!;
    protected JwksDocument JwksDocument = null!;
    protected IEndpointResolver EndpointResolver = null!;
    protected UserInteraction UserInteraction = null!;
    protected SigningAlg TokenSigningAlg = SigningAlg.RsaSha256;

    protected const string LevelOfAssuranceLow = AuthenticationContextReferenceConstants.LevelOfAssuranceLow;
    protected const string LevelOfAssuranceSubstantial = AuthenticationContextReferenceConstants.LevelOfAssuranceSubstantial;
    protected const string LevelOfAssuranceStrict = AuthenticationContextReferenceConstants.LevelOfAssuranceStrict;

    protected BaseUnitTest(ITestOutputHelper outputHelper)
    {
        IdentityModelEventSource.ShowPII = true;
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();
        OutputHelper = outputHelper;
    }

    protected Task SaveChangesAsync() => IdentityContext.SaveChangesAsync();
    protected Task<Scope> GetScope(string name) => IdentityContext.Set<Scope>().SingleAsync(x => x.Name == name);
    protected Task<AuthorizationDetailType> GetAuthorizationDetailType(string name) => IdentityContext.Set<AuthorizationDetailType>().SingleAsync(x => x.Name == name);
    protected Task<GrantType> GetGrantType(string name) => IdentityContext.Set<GrantType>().SingleAsync(x => x.Name == name);
    protected Task<ResponseType> GetResponseType(string name) => IdentityContext.Set<ResponseType>().SingleAsync(x => x.Name == name);
    protected Task<AuthenticationMethodReference> GetAuthenticationMethodReference(string name) => IdentityContext.Set<AuthenticationMethodReference>().SingleAsync(x => x.Name == name);
    protected Task<AuthenticationContextReference> GetAuthenticationContextReference(string name) => IdentityContext.Set<AuthenticationContextReference>().SingleAsync(x => x.Name == name);
    protected Task<Claim> GetClaim(string name) => IdentityContext.Set<Claim>().SingleAsync(x => x.Name == name);
    
    protected async Task AddEntity<T>(T entity) where T : class
    {
        await IdentityContext.Set<T>().AddAsync(entity);
        await IdentityContext.SaveChangesAsync();
    }

    protected IServiceCollection ConfigureServices(IServiceCollection services)
    {
        services.AddOptions<DiscoveryDocument>().Configure(options =>
        {
            options.Issuer = "https://localhost:5000";
            options.ClaimsSupported = ClaimNameConstants.SupportedEndUserClaims;
            options.GrantManagementActionsSupported = GrantManagementActionConstants.GrantManagementActions;
            options.AuthorizationDetailsTypesSupported = AuthorizationDetailTypeConstants.AuthorizationDetailTypes;
            options.AcrValuesSupported =
                [LevelOfAssuranceLow, LevelOfAssuranceSubstantial, LevelOfAssuranceStrict];

            var supportedSigningAlgorithms = JwsAlgConstants.AlgValues;
            var supportedEncryptionAlgorithms = JweAlgConstants.AlgValues;
            var supportedEncryptionEncoding = JweEncConstants.EncValues;

            options.IntrospectionEndpointAuthSigningAlgValuesSupported = supportedSigningAlgorithms;
            options.RevocationEndpointAuthSigningAlgValuesSupported = supportedSigningAlgorithms;
            options.DPoPSigningAlgValuesSupported = supportedSigningAlgorithms;

            options.TokenEndpointAuthSigningAlgValuesSupported = supportedSigningAlgorithms;
            options.TokenEndpointAuthEncryptionAlgValuesSupported = supportedEncryptionAlgorithms;
            options.TokenEndpointAuthEncryptionEncValuesSupported = supportedEncryptionEncoding;

            options.RequestObjectSigningAlgValuesSupported = supportedSigningAlgorithms;
            options.RequestObjectEncryptionAlgValuesSupported = supportedEncryptionAlgorithms;
            options.RequestObjectEncryptionEncValuesSupported = supportedEncryptionEncoding;

            options.UserinfoSigningAlgValuesSupported = supportedSigningAlgorithms;
            options.UserinfoEncryptionAlgValuesSupported = supportedEncryptionAlgorithms;
            options.UserinfoEncryptionEncValuesSupported = supportedEncryptionEncoding;

            options.IdTokenSigningAlgValuesSupported = supportedSigningAlgorithms;
            options.IdTokenEncryptionAlgValuesSupported = supportedEncryptionAlgorithms;
            options.IdTokenEncryptionEncValuesSupported = supportedEncryptionEncoding;
        });
        services.AddOptions<JwksDocument>().Configure(options =>
        {
            options.SigningKeys =
            [
                new(RsaSecurityKey, SigningAlg.RsaSha256),
                new(RsaSecurityKey, SigningAlg.RsaSha384),
                new(RsaSecurityKey, SigningAlg.RsaSha512),
                new(RsaSecurityKey, SigningAlg.RsaSsaPssSha256),
                new(RsaSecurityKey, SigningAlg.RsaSsaPssSha384),
                new(RsaSecurityKey, SigningAlg.RsaSsaPssSha512),
                new(ECDsaSecurityKey, SigningAlg.EcdsaSha256),
                new(ECDsaSecurityKey, SigningAlg.EcdsaSha384),
                new(ECDsaSecurityKey, SigningAlg.EcdsaSha512),
                new(MlDsaSecurityKey(MLDsaAlgorithm.MLDsa44), SigningAlg.MlDsa44),
                new(MlDsaSecurityKey(MLDsaAlgorithm.MLDsa65), SigningAlg.MlDsa65),
                new(MlDsaSecurityKey(MLDsaAlgorithm.MLDsa87), SigningAlg.MlDsa87),
            ];

            options.EncryptionKeys =
            [
                new(RsaSecurityKey, EncryptionAlg.RsaOAEP),
                new(ECDsaSecurityKey, EncryptionAlg.EcdhEsA128KW),
                new(ECDsaSecurityKey, EncryptionAlg.EcdhEsA192KW),
                new(ECDsaSecurityKey, EncryptionAlg.EcdhEsA256KW)
            ];

            options.GetTokenSigningKey =
                () => options.SigningKeys.Single(x => x.Alg == TokenSigningAlg);
        });
        services.AddOptions<UserInteraction>().Configure(options =>
        {
            options.LoginUri = "https://localhost:5000/login";
            options.ConsentUri = "https://localhost:5000/consent";
            options.AccountSelectionUri = "https://localhost:5000/select-account";
            options.LogoutUri = "https://localhost:5000/logout";
            options.VerificationUri = "https://localhost:5000/device";
        });
        services.AddOptions<TokenValidationOptions>().Configure(options =>
        {
            options.ClockSkew = TimeSpan.FromSeconds(10);
        });

        services
            .AddAuthServer()
            .AddCleanupBackgroundServices()
            .AddJwksHttpClient()
            .AddLogoutHttpClient()
            .AddRequestHttpClient()
            .AddSectorHttpClient()
            .AddAuthorizationCode()
            .AddClientCredentials()
            .AddRefreshToken()
            .AddDeviceCode()
            .AddTokenExchange()
            .AddRevocation()
            .AddIntrospection()
            .AddDiscovery()
            .AddJwks()
            .AddGrantManagementQuery()
            .AddGrantManagementRevoke()
            .AddEndSession()
            .AddUserinfo()
            .AddRegister()
            .AddPushedAuthorization()
            .AddAuthorizationDbContext((_, contextOptions) =>
            {
                contextOptions.UseSqlite(_connection,
                    optionsBuilder =>
                    {
                        optionsBuilder.UseQuerySplittingBehavior(QuerySplittingBehavior.SplitQuery);
                    });
            });

        services.AddScoped<IDistributedCache, InMemoryCache>();
        services.AddScoped<IUserClaimService, UserClaimService>();
        services.AddScoped<IAuthenticatedUserAccessor, AuthenticatedUserAccessor>();
        services.AddScoped<IAuthenticationContextReferenceResolver, AuthenticationContextReferenceResolver>();
        services.AddScoped<IExtendedAuthorizationDetailValidator, ExtendedAuthorizationDetailValidator>();

        return services;
    }

    protected IServiceProvider BuildServiceProvider(Action<IServiceCollection>? configure = null)
    {
        var services = new ServiceCollection();
        ConfigureServices(services);
        configure?.Invoke(services);
        var serviceProvider = services.BuildServiceProvider();
        var identityContext = serviceProvider.GetRequiredService<AuthorizationDbContext>();
        IdentityContext = identityContext;
        IdentityContext.Database.EnsureCreated();

        CreateAuthenticationContextReferences().GetAwaiter().GetResult();
        CreateAuthorizationDetailTypes().GetAwaiter().GetResult();

        var discoveryDocument = serviceProvider.GetRequiredService<IOptionsSnapshot<DiscoveryDocument>>();
        DiscoveryDocument = discoveryDocument.Value;

        var jwksDocument = serviceProvider.GetRequiredService<IOptionsSnapshot<JwksDocument>>();
        JwksDocument = jwksDocument.Value;

        var endpointResolver = serviceProvider.GetRequiredService<IEndpointResolver>();
        EndpointResolver = endpointResolver;

        JwtBuilder = new JwtBuilder(DiscoveryDocument, JwksDocument, EndpointResolver);

        var userInteraction = serviceProvider.GetRequiredService<IOptionsSnapshot<UserInteraction>>();
        UserInteraction = userInteraction.Value;

        return serviceProvider;
    }

    protected static AuthorizationDetailsDto GetAuthorizationDetails(IReadOnlyCollection<AuthorizationDetailDto> authorizationDetails)
    {
        foreach (var authorizationDetail in authorizationDetails)
        {
            authorizationDetail.RawJson = JsonSerializer.SerializeToElement(authorizationDetail);
        }

        var authorizationDetailsDto = new AuthorizationDetailsDto
        {
            AuthorizationDetails = authorizationDetails,
            RawJson = JsonSerializer.SerializeToElement(authorizationDetails)
        };
        return authorizationDetailsDto;
    }

    private static MlDsaSecurityKey MlDsaSecurityKey(MLDsaAlgorithm algorithm) => new(MLDsa.GenerateKey(algorithm))
    {
        KeyId = Guid.NewGuid().ToString()
    };

    private async Task CreateAuthenticationContextReferences()
    {
        var authenticationContextReferenceLow = new AuthenticationContextReference(LevelOfAssuranceLow);
        var authenticationContextReferenceSubstantial = new AuthenticationContextReference(LevelOfAssuranceSubstantial);
        var authenticationContextReferenceStrict = new AuthenticationContextReference(LevelOfAssuranceStrict);
        await AddEntity(authenticationContextReferenceLow);
        await AddEntity(authenticationContextReferenceSubstantial);
        await AddEntity(authenticationContextReferenceStrict);
    }

    private async Task CreateAuthorizationDetailTypes()
    {
        var openidAuthorizationDetailType = new AuthorizationDetailType(AuthorizationDetailTypeConstants.OpenId);
        await AddEntity(openidAuthorizationDetailType);

        var profileAuthorizationDetailType = new AuthorizationDetailType(AuthorizationDetailTypeConstants.Profile);
        await AddEntity(profileAuthorizationDetailType);
    }
}