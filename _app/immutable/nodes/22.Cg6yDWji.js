import{B as e,C as t,D as n,N as r,P as i,T as a,U as o,W as s,_ as c,b as l,i as u,n as d,o as f,w as p,y as m,z as h}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as g}from"../chunks/B5VIv-ZB.js";import"../chunks/D94CYYjM.js";import{t as _}from"../chunks/KwGcAJ_j.js";import{t as v}from"../chunks/CgykUth7.js";import{n as y,t as b}from"../chunks/qkFCCDTp.js";import{n as x,t as S}from"../chunks/D7JF2y0v.js";var C=m(`<p>The client (or relying party RP) can initiate logout at the IdP through an end session endpoint.
        The flow can logout the end user of the initiating client, or end the session at the IdP, and logging out all clients on the session of the end user.</p> <p>The logout of all clients is done through backchannel logout from the IdP.</p> <br/> <p>The following image shows the logout flow, from logout at the client, to backchannel logout at the identity provider.</p> <br/> <figure><img class="mx-auto" alt="rp-initiated logout flow"/> <figcaption class="text-center">Image 1: RP-Initiated Logout flow</figcaption></figure>`,1),w=m(`<p>The page being displayed for the end-user is custom and defined at the LogoutUri.</p>`),T=m(`<p>Once the client has initiated the logout flow, the client redirects to the identity provider "end-session" endpoint.</p> <p>The identity provider then provides a page for the end-user to let the user either continue logging out from the client, or continue a single sign out flow.</p> <p>The single sign out flow differs by initiating a backchannel logout request to all clients with grants in the end-user's session.
        Whereas only logging out from the initiating client, requests backchannel logout to that client, and the session is not revoked.</p> <br/> <!> <br/> <p>The request parameters for the end session endpoint are described in table 2.</p> <br/> <!> <br/> <p>The following HTTP example shows an end-session request.</p> <!> <br/> <p>The following HTTP example shows an end-session response, redirecting to the LogoutUri.</p> <!> <br/> <p>The following HTTP example shows an end-session response, redirecting to the PostLogoutRedirectUri.</p> <!>`,1),E=m(`<p>Once the end user has logged out, a request is sent from the IdP to the client logging out on behalf of the end user, and optionally all clients participating in the session.</p> <br/> <p>The request parameters for the backchannel logout endpoint are described in table 3.</p> <br/> <!> <br/> <p>The following HTTP example shows a backchannel logout request to a client.</p> <p>The endpoint is defined by the client, through their client metadata.
        The endpoint must accept the POST method, and the body content type is "application/x-www-form-urlencoded".</p> <br/> <!> <br/> <p>The following HTTP example shows a backchannel logout response.</p> <br/> <!>`,1),D=m(`<p>The token must contain a sid or sub claim, and optionally it can contain both.</p>`),O=m(`<p>The logout token is a structured JWT and is signed the same as an Id token.
        It can optionally be encrypted the same as an Id token.
        The behaviour is defined by the client metadata for id tokens.</p> <p>The token contains the fields defined in table 4.</p> <br/> <!> <br/> <!> <br/> <p>The following JSON example shows a base64 decoded logout token sent to a backchannel logout endpoint.</p> <p>The signature block is omitted.</p> <!>`,1),k=m(`<!> <!> <!> <!> <!> <!>`,1);function A(m,A){e(A,!1);let j=[`Name`,`Description`],M=[[new x(`OpenId Connect RP-Initiated Logout`,`https://openid.net/specs/openid-connect-rpinitiated-1_0.html`),new x(`Specification for the RP to logout at the IdP`)],[new x(`OpenId Connect Backchannel Logout`,`https://openid.net/specs/openid-connect-backchannel-1_0.html`),new x(`Specification for the IdP to logout clients`)],[new x(`OpenId Connect Core`,`https://openid.net/specs/openid-connect-core-1_0.html`),new x(`Core specification for OpenId Connect`)]],N=[`Name`,`Description`],P=[[new x(`id_token_hint`),new x(`Id token belonging to the end user logging out. This is optional.`)],[new x(`client_id`),new x(`ClientId of the client logging out on behalf of the end user. This is optional.`)],[new x(`post_logout_redirect_uri`),new x(`URI to redirect to after logging out. This is optional.`)],[new x(`state`),new x(`State parameter used with the redirect URI to mitigate CSRF attacks. This is required if redirect uri is provided.`)]],F=[`Name`,`Description`],I=[[new x(`logout_token`),new x(`JWT containing claims about the end user being logged out.`)]],L=[`Name`,`Description`],R=[[new x(`iss`),new x(`URI of AuthServer, as defined in the discovery document. This is required.`)],[new x(`sub`),new x(`End user identifier. This is required if sid is not provided.`)],[new x(`aud`),new x(`Client identifier. This is required.`)],[new x(`iat`),new x(`Time of token issuance. This is required.`)],[new x(`exp`),new x(`Time of token expiration. This is required.`)],[new x(`jti`),new x(`Token identifier. This is required.`)],[new x(`sid`),new x(`Session identifier. This is required if sub is not provided.`)],[new x(`typ`),new x(`Type of JsonWebToken. This is a required header and must be logout+jwt.`)],[new x(`events`),new x(`JSON object, with field http://schemas.openid.net/event/backchannel-logout. This is a required.`)]];d();var z=k();f(`1qlspw5`,e=>{r(()=>{t.title=`RP-Initiated Logout`})});var B=a(z);y(B,{title:`RP-Initiated Logout`});var V=n(B,2);b(V,{title:`Introduction`,children:(e,t)=>{var r=C(),l=n(a(r),10),d=p(l);o(2),s(l),i(e=>u(d,`src`,e),[()=>g(`rp-initiated-logout.png`)]),c(e,r)},$$slots:{default:!0}});var H=n(V,2);b(H,{title:`Specifications`,children:(e,t)=>{S(e,{title:`Specifications`,tableNumber:1,get headers(){return j},get rowCellDefinitions(){return M}})},$$slots:{default:!0}});var U=n(H,2);b(U,{title:`End session endpoint`,children:(e,t)=>{var r=T(),i=n(a(r),8);v(i,{children:(e,t)=>{var n=w();c(e,n)},$$slots:{default:!0}});var s=n(i,8);S(s,{title:`End session request fields`,tableNumber:2,get headers(){return N},get rowCellDefinitions(){return P}});var u=n(s,6);_(u,{children:(e,t)=>{o();var n=l();n.nodeValue=`
GET /connect/end-session?id_token_hint=eybjsdvbb HTTP/1.1
Host: idp.authserver.dk
`,c(e,n)},$$slots:{default:!0}});var d=n(u,6);_(d,{children:(e,t)=>{o();var n=l();n.nodeValue=`
HTTP/1.1 303 SeeOther
Location: https://idp.authserver.dk/SignOut
Cache-Control: no-cache, no-store
`,c(e,n)},$$slots:{default:!0}});var f=n(d,6);_(f,{children:(e,t)=>{o();var n=l();n.nodeValue=`
HTTP/1.1 303 SeeOther
Location: https://app.example.com/logout-callback?state=narfojdobnob
Cache-Control: no-cache, no-store
`,c(e,n)},$$slots:{default:!0}}),c(e,r)},$$slots:{default:!0}});var W=n(U,2);b(W,{title:`Backchannel logout endpoint`,children:(e,t)=>{var r=E(),i=n(a(r),8);S(i,{title:`Backchannel logout request fields`,tableNumber:3,get headers(){return F},get rowCellDefinitions(){return I}});var s=n(i,10);_(s,{children:(e,t)=>{o();var n=l();n.nodeValue=`
POST /backchannel-logout HTTP/1.1
Host: app.example.com
Content-Type: application/x-www-form-urlencoded

logout_token=eyascdiuvbiuv
`,c(e,n)},$$slots:{default:!0}});var u=n(s,8);_(u,{children:(e,t)=>{o();var n=l();n.nodeValue=`
HTTP/1.1 200 Ok
`,c(e,n)},$$slots:{default:!0}}),c(e,r)},$$slots:{default:!0}});var G=n(W,2);b(G,{title:`Logout token`,children:(e,t)=>{var r=O(),i=n(a(r),6);S(i,{title:`Logout token fields`,tableNumber:4,get headers(){return L},get rowCellDefinitions(){return R}});var s=n(i,4);v(s,{children:(e,t)=>{var n=D();c(e,n)},$$slots:{default:!0}});var u=n(s,8);_(u,{children:(e,t)=>{o();var n=l();n.nodeValue=`
{
  "typ": "logout+jwt",
  "alg": "ES256"
}
.
{
  "iss": "https://idp.authserver.dk",
  "sub": "527deb3f-ea48-46c5-bb94-4d267a080fa7",
  "sid": "2a105f5a-06fc-4c5b-ba92-88ac2524b44b",
  "aud": "16a5c393-0084-4e2b-a538-f1c8a50b6161",
  "iat": 1471566154,
  "exp": 1471569754,
  "jti": "2c91dc13-6c7b-4dff-9f1c-e10c48bc549c",
  "events": {
    "http://schemas.openid.net/event/backchannel-logout"
  }
}
`,c(e,n)},$$slots:{default:!0}}),c(e,r)},$$slots:{default:!0}}),c(m,z),h()}export{A as component};