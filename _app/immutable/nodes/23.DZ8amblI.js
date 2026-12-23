import{C as e,D as t,N as n,T as r,U as i,_ as a,b as o,o as s,y as c}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as l}from"../chunks/KwGcAJ_j.js";import{t as u}from"../chunks/CgykUth7.js";import{n as d,t as f}from"../chunks/qkFCCDTp.js";import{t as p}from"../chunks/CIoYV3CB.js";var m=c(`<p>The following sections describe how to setup AuthServer framework in
        your solution. <br/> The example code is written for an AspNetCore WebApp in .NET 10. <br/> If you don't want to read the setup documentation, but just want to head directly into the code,
        then take a look at the MVP setup in <a href="https://github.com/jokk-itu/authserver-framework/tree/main/src/AuthServer.TestIdentityProvider">AuthServer.TestIdentityProvider</a>.</p>`),h=c(`<p>The JwksDocument is responsible for defining keys for signing and
        encrypting tokens.</p> <!> <!> <p>The DiscoveryDocument is responsible for defining metadata about your
        AuthServer instance. It is only customizable properties that are
        exposed, as some are internally handled.</p> <!> <p>The UserInteraction is responsible for defining URL's for AuthServer to
        redirect to, when processing OpenId Connect requests. For example, when
        redirecting from the authorize endpoint or the end-session endpoint.</p> <!> <p>If your deployment is distributed, such that you have multiple deployments of AuthServer, then it is important to handle clock drifting.
        This is important as creating tokens and verifying tokens can happen on different machines.
        The token validation can be customized to allow a ClockSkew of a custom TimeSpan.</p> <!> <p>Endpoints can be customized using the EndpointOptions.
        For example, to require authentication for POST in the register endpoint.</p> <!>`,1),g=c(`<p>The modules in AuthServer are built to be dynamically turned on or off
        during runtime. This is handled through the library
        Microsoft.FeatureManagement.</p> <!>`,1),_=c(`<p>Some tables can grow very large over time, and it is therefore important to cleanup rows that cannot be used anymore.
        There exist BackgroundServices to automatically cleanup rows for Session, AuthorizationGrant and Token tables.
        Rows being deleted are only revoked or expired.
        These services can be configured using the following options fields.</p> <!>`,1),v=c(`<b>AuthServer.Cache.Abstractions.IDistributedCache</b> <p>Its purpose is to act as a distributed cache for multi instance deployments.
        If you only have a single instance, then an in-memory cache implementation is sufficient.
        The cache only contains keys and values.</p> <p>An implementation is required for the interface, as the cache is a core component of the framework.</p> <p>An example implementation using Redis.StackExchange can be seen below.</p> <!> <br/> <b>AuthServer.Authentication.Abstractions.IUserClaimService</b> <p>Its purpose is to return end user's claims, such that they can be used in tokens and at the userinfo endpoint.
        This should connect to your datastore, where you persist information about end users.</p> <p>An implementation is required if end users are supported in your custom AuthServer implementation.</p> <br/> <b>AuthServer.Authentication.Abstractions.IAuthenticatedUserAccessor</b> <p>Its purpose is to provide access to currently authenticated identities, in the user's browser.
        This is needed to determine if SSO can be performed, or if the user must choose which identity to login with.
        This can be implemented using the cookie authentication handler provided through AspNet.Core.</p> <p>An implementation is required if end users are supported in your custom AuthServer implementation.</p> <br/> <b>AuthServer.Authorize.Abstractions.IAuthenticationContextReferenceResolver</b> <p>Its purpose is to return an AuthenticationContextReference from an AuthenticationMethodReference.</p> <br/> <b>AuthServer.TokenByGrant.TokenExchangeGrant.Abstractions.IExtendedTokenExchangeRequestValidator</b> <p>Its purpose is to allow for customizing validation during token exchange grant type at the token endpoint.</p>`,1),y=c(`<p>The following example shows how to add services for AuthServer, and how
        to setup AuthServer in the AspNetCore HTTP request pipeline.</p> <!>`,1),b=c(`<p>Remember to change the ClientUri to your deployment URL.</p>`),x=c(`<p>Once migrations have been created and applied to the database, the
        initial data must be added.</p> <br/> <p>AuthenticationContextReferences must be added. The following example
        inserts a single row in the AuthenticationContextReference table.</p> <!> <p>The IdentityProvider must be added. The following example inserts
        AuthServer as a client, and authorizes AuthServer to receive tokens with
        scopes.</p> <!> <!> <p>Custom Scopes can be added. The following example inserts a single row
        in the Scope table.</p> <!>`,1),S=c(`<p>There are heplful services in the framework, which can be used to make authorization grants and consent, used during end user authentication.
        For example, during authorize of the authorization_code grant type or during redeeming the user code of device_code grant type.</p> <p>The following interfaces can be injected and used. They all exist in the namespace AuthServer.UserInterface.Abstractions.</p> <b>IAuthorizationCodeGrantService</b> <p>Service used to create/update grants during the grant type authorization_code.</p> <br/> <b>IAuthorizeService</b> <p>Service used for general functionality during the authorize endpoint.</p> <br/> <b>IConsentGrantService</b> <p>Service used for granting and getting consents of end-users.</p> <br/> <b>IDeviceAuthorizeService</b> <p>Service used for general functionality during the device endpoint, used for redeeming the user code.</p> <br/> <b>IDeviceCodeGrantService</b> <p>Service used to create/update grants during the grant type device_code.</p> <br/> <b>IEndSessionService</b> <p>Service used for general functionality during the end session endpoint.</p> <br/>`,1),C=c(`<p>Requesting clients from AuthServer, such as during backchannel logout, uses HttpClients and they can be extended.</p> <p>During the setup at Program.cs, you can pass an Action where you can configure the HttpClient.</p> <p>It is setup per integration, such as backchannel logout.</p> <!> <!>`,1),w=c(`<!> <!> <!> <!> <!> <!> <!> <!> <!> <!>`,1);function T(c){var T=w();s(`qwvjmj`,t=>{n(()=>{e.title=`IdentityProvider setup overview`})});var E=r(T);d(E,{title:`Setup`});var D=t(E,2);f(D,{title:`Introduction`,children:(e,t)=>{var n=m();a(e,n)},$$slots:{default:!0}});var O=t(D,2);f(O,{title:`Options`,children:(e,n)=>{var s=h(),c=t(r(s),2);u(c,{children:(e,t)=>{i();var n=o(`There must only be registered one key per algorithm. The algorithm is set in the constructor of the key.`);a(e,n)},$$slots:{default:!0}});var d=t(c,2);l(d,{children:(e,t)=>{i();var n=o();n.nodeValue=`
// Inside Program.cs
using AuthServer.Options;
using AuthServer.Enums;
                            
var builder = WebApplication.CreateBuilder(args);
var rsa = RSA.Create(3072);
var rsaSecurityKey = new RsaSecurityKey(rsa)
{
  KeyId = Guid.NewGuid().ToString();
};
builder.Services
    .AddOptions<JwksDocument>()
    .Configure(options =>
    {
        options.SigningKeys = [rsaSecurityKey, new SigningKey(SigningAlg.RsaSha256)];
        options.GetTokenSigningKey = () => options.SigningKeys.Single();
    });
`,a(e,n)},$$slots:{default:!0}});var f=t(d,4);l(f,{children:(e,t)=>{i();var n=o();n.nodeValue=`
// Inside Program.cs
using AuthServer.Options;
            
var builder = WebApplication.CreateBuilder(args);
builder.Services
    .AddOptions<DiscoveryDocument>()
    .Configure(options =>
    {
        options.Issuer = "https://idp.authserver.dk";
        options.ClaimsSupported = ["name", "address", "roles"];
        options.Scopes = ["openid", "profile"];
    });
`,a(e,n)},$$slots:{default:!0}});var p=t(f,4);l(p,{children:(e,t)=>{i();var n=o();n.nodeValue=`
// Inside Program.cs
using AuthServer.Options;
            
var builder = WebApplication.CreateBuilder(args);
builder.Services
    .AddOptions<UserInteraction>()
    .Configure(options =>
    {
        options.AccountSelectionUri = "https://idp.authserver.dk/select-account";
        options.ConsentUri = "https://idp.authserver.dk/consent";
        options.LoginUri = "https://idp.authserver.dk/login";
        options.LogoutUri = "https://idp.authserver.dk/logout";
        options.VerificationUri = "https://idp.authserver.dk/device";
    });
`,a(e,n)},$$slots:{default:!0}});var m=t(p,4);l(m,{children:(e,t)=>{i();var n=o();n.nodeValue=`               
// Inside Program.cs
using AuthServer.Options;
            
var builder = WebApplication.CreateBuilder(args);
builder.Services
    .AddOptions<TokenValidationOptions>()
    .Configure(options =>
    {
        options.ClockSkew = TimeSpan.FromSeconds(10);
        options.ClientTokenLifetimeWindow = TimeSpan.FromSeconds(60);
    });
`,a(e,n)},$$slots:{default:!0}});var g=t(m,4);l(g,{children:(e,t)=>{i();var n=o();n.nodeValue=`
// Inside Program.cs
using AuthServer.Options;

var builder = WebApplication.CreateBuilder(args);

// Setup your Authentication scheme

builder.Services
    .AddOptions<EndpointOptions>()
    .Configure(options =>
    {
        options.ClientRegistrationAuthenticationScheme = "NameOfAuthenticationScheme";
    });
`,a(e,n)},$$slots:{default:!0}}),a(e,s)},$$slots:{default:!0}});var k=t(O,2);f(k,{title:`Feature management`,children:(e,n)=>{var s=g(),c=t(r(s),2);l(c,{children:(e,t)=>{i();var n=o();n.nodeValue=`
// Inside appsettings.json
{
  "FeatureManagement": {
    "TokenIntrospection": true,
    "TokenRevocation": true,
    "AuthorizationCode": true,
    "RefreshToken": true,
    "ClientCredentials": true,
    "DeviceCode": true,
    "TokenExchange": true
    "Userinfo": true,
    "GrantManagementRevoke": true,
    "GrantManagementQuery": true,
    "RegisterGet": true,
    "RegisterDelete": true,
    "RegisterPut": true,
    "RegisterPost": true,
    "EndSession": true,
    "PushedAuthorization": true,
    "Authorize": true,
    "DeviceAuthorization": true,
    "Discovery": true,
    "Jwks": true
  }
}
`,a(e,n)},$$slots:{default:!0}}),a(e,s)},$$slots:{default:!0}});var A=t(k,2);f(A,{title:`Automatic cleanup`,children:(e,n)=>{var s=_(),c=t(r(s),2);l(c,{children:(e,t)=>{i();var n=o();n.nodeValue=`
// Inside Program.cs
using AuthServer.Options;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddOptions<CleanupOptions>(options =>
{
  options.RunSessionCleanup = true;
  options.SessionCleanupIntervalInSeconds = 5;
  options.SessionCleanupBatchSize = 100;

  options.RunAuthorizationGrantCleanup = true;
  options.AuthorizationGrantCleanupIntervalInSeconds = 5;
  options.AuthorizationGrantCleanupBatchSize = 100;

  options.RunTokenCleanup = true;
  options.RunTokenCleanupIntervalInSeconds = 5;
  options.RunTokenCleanupBatchSize = 100;
});
`,a(e,n)},$$slots:{default:!0}}),a(e,s)},$$slots:{default:!0}});var j=t(A,2);f(j,{title:`Interfaces`,children:(e,n)=>{var s=v(),c=t(r(s),8);l(c,{children:(e,t)=>{i();var n=o();n.nodeValue=`
using AuthServer.Cache.Abstractions;
using System.Text.Json;

namespace CustomAuthServer.Cache;
public class DistributedCache : IDistributedCache
{
    private readonly ConnectionMultiplexer _connectionMultiplexer;

    // The ConnectionMultiplexer is setup in the DependencyInjection container
    public DistributedCache(ConnectionMultiplexer connectionMultiplexer)
    {
        _connectionMultiplexer = connectionMultiplexer;
    }

    public virtual Task<T?> Get<T>(string key, CancellationToken cancellationToken) where T : class
    {
        var database = _connectionMultiplexer.GetDatabase();
        return await database.StringGetAsync(key);
    }

    public virtual Task Add<T>(string key, T entity, DateTime? expiresOn, CancellationToken cancellationToken) where T : class
    {
        var database = _connectionMultiplexer.GetDatabase();
        await database.StringSetAsync(key, JsonSerializer.Serialize(entity));
    }

    public virtual Task Delete(string key, CancellationToken cancellationToken)
    {
        var database = _connectionMultiplexer.GetDatabase();
        await database.KeyDeleteAsync(key);
    }
}
        `,a(e,n)},$$slots:{default:!0}}),i(28),a(e,s)},$$slots:{default:!0}});var M=t(j,2);f(M,{title:`Startup`,children:(e,n)=>{var s=y(),c=t(r(s),2);l(c,{children:(e,t)=>{i();var n=o();n.nodeValue=`
// Inside Program.cs
var builder = WebApplication.CreateBuilder(args);
builder.Services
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
    .AddAuthorizationDbContext((_, dbContextConfigurator) =>
    {
        // Register the connection and migrations placement
        dbContextConfigurator.UseSqlServer(
            builder.Configuration.GetConnectionString("Default"),
            optionsBuilder =>
            {
                optionsBuilder.MigrationsAssembly("Custom.AuthServer.Assembly");
                optionsBuilder.UseQuerySplittingBehavior(QuerySplittingBehavior.SplitQuery);
            });
    });
            
var app = builder.Build();
            
// The invocation must occur after Authorization
app.UseAuthServer();
            
app.Run();
`,a(e,n)},$$slots:{default:!0}}),a(e,s)},$$slots:{default:!0}});var N=t(M,2);f(N,{title:`Database`,children:(e,n)=>{var s=x(),c=t(r(s),6);l(c,{children:(e,t)=>{i();var n=o();n.nodeValue=`
INSERT INTO AuthenticationContextReference ([Name])
VALUES ('urn:authserver:loa:low')
        `,a(e,n)},$$slots:{default:!0}});var d=t(c,4);u(d,{children:(e,t)=>{var n=b();a(e,n)},$$slots:{default:!0}});var f=t(d,2);l(f,{children:(e,t)=>{i();var n=o();n.nodeValue=`
INSERT INTO Client (
  Id, [Name], ClientUri, ApplicationType, 
  TokenEndpointAuthMethod, TokenEndpointAuthSigningAlg,
  CreatedAt, AccessTokenExpiration, DPoPNonceExpiration, RequireConsent,
  RequirePushedAuthorizationRequests, RequireReferenceToken,
  RequireSignedRequestObject, RequireIdTokenClaims, RequireDPoPBoundAccessTokens)
VALUES (
  NEWID(), 'authserver', 'https://idp.authserver.dk',
  0, 0, 0, GETUTCDATE(), 0, 0, 0, 0, 0, 0, 0, 0)
           
DECLARE @ClientId UNIQUEIDENTIFIER = SCOPE_IDENTITY()
            
INSERT INTO ClientScope (ClientId, ScopeId)
VALUES
  (@ClientId, 7), -- authserver:userinfo
  (@ClientId, 9), -- grant_management_query
  (@ClientId, 10) -- grant_management_revoke
`,a(e,n)},$$slots:{default:!0}});var p=t(f,4);l(p,{children:(e,t)=>{i();var n=o();n.nodeValue=`
INSERT INTO Scope (Name)
VALUES ('value:of:custom:scope')
`,a(e,n)},$$slots:{default:!0}}),a(e,s)},$$slots:{default:!0}});var P=t(N,2);f(P,{title:`Authorization and Consent`,children:(e,t)=>{var n=S();i(38),a(e,n)},$$slots:{default:!0}});var F=t(P,2);f(F,{title:`HttpClient configurations`,children:(e,n)=>{var s=C(),c=t(r(s),6);p(c,{children:(e,t)=>{i();var n=o(`It is very important to configure the HttpClients, and the default setup configures a strict Timeout and response Content size. This limits the attack surface of Denial of Service.`);a(e,n)},$$slots:{default:!0}});var u=t(c,2);l(u,{children:(e,t)=>{i();var n=o();n.nodeValue=`
// Inside Program.cs
var builder = WebApplication.CreateBuilder(args);
builder.Services
    .AddAuthServer()
    .AddLogoutHttpClient(httpClient =>
    {
        httpClient.Timeout = TimeSpan.FromSeconds(2);
        httpClient.MaxResponseContentBufferSize = 1024 * 32;
    });
`,a(e,n)},$$slots:{default:!0}}),a(e,s)},$$slots:{default:!0}}),a(c,T)}export{T as component};