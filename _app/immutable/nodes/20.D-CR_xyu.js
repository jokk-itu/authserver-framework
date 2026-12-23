import{B as e,C as t,D as n,N as r,T as i,U as a,_ as o,b as s,n as c,o as l,y as u,z as d}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as f}from"../chunks/KwGcAJ_j.js";import{t as p}from"../chunks/CgykUth7.js";import{n as m,t as h}from"../chunks/qkFCCDTp.js";import{n as g,t as _}from"../chunks/D7JF2y0v.js";var v=u(`<p>When the client has received its initial access token,
        it can be efficient to refresh the token when it expires,
        or if the tokens scope or audience needs to be updated.</p> <p>The use case is covered by the refresh_token grant type,
        which exchanges a fresh access token by a refresh_token.</p> <br/> <p>The refresh token typically has a longer lifetime than the access tokens,
        and can be defined in the client metadata.</p> <br/> <p>If the refresh token request uses DPoP,
        and the client is public, then the refresh token must also be DPoP bound.</p> <!>`,1),y=u(`<p>The request contains a refresh token from the initial token request,
        which returned the first token from another grant such as authorization_code.</p> <br/> <p>It is possible refresh a token, and only contain a subset of the grant's scope. Then you would need to pass a scope parameter along the request.</p> <p>You can also keep the original scope, and omit the scope parameter.</p> <br/> <p>The following HTTP example shows a token request using the code from the identity provider.</p> <!> <p>The following HTTP example shows a token response containing tokens exchanged from the refresh token.</p> <!>`,1),b=u(`<!> <!> <!> <!>`,1);function x(u,x){e(x,!1);let S=[`Name`,`Description`],C=[[new g(`OAuth2.1`,`https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/`),new g(`Core specification for OAuth`)],[new g(`OpenId Connect`,`https://openid.net/specs/openid-connect-core-1_0.html`),new g(`Core specification for OpenId Connect`)]];c();var w=b();l(`1nv3v2h`,e=>{r(()=>{t.title=`Refresh Token Grant`})});var T=i(w);m(T,{title:`Refresh Token`});var E=n(T,2);h(E,{title:`Introduction`,children:(e,t)=>{var r=v(),c=n(i(r),12);p(c,{children:(e,t)=>{a();var n=s(`It is recommended to sender-constraint the refresh token, instead of rotating refresh tokens.`);o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}});var D=n(E,2);h(D,{title:`Specifications`,children:(e,t)=>{_(e,{title:`Specifications`,tableNumber:1,get headers(){return S},get rowCellDefinitions(){return C}})},$$slots:{default:!0}});var O=n(D,2);h(O,{title:`Token Endpoint`,children:(e,t)=>{var r=y(),c=n(i(r),12);f(c,{children:(e,t)=>{a();var n=s();n.nodeValue=`
POST /connect/token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=refresh_token
&refresh_token=SplxlOBeZQQYbYS6WxSbIA
`,o(e,n)},$$slots:{default:!0}});var l=n(c,4);f(l,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Cache-Control: no-cache, no-store

{
  "access_token":"2YotnFZFEjr1zCsicMWpAA",
  "token_type":"Bearer",
  "expires_in":3600,
  "scope":"weather:read",
  "id_token":"eyJhbGciOiJSUzI1NiIsImtpZCI...",
  "grant_id":"78FF77E8-F146-4F37-9C28-5FD0BC936980"
}
        `,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}}),o(u,w),d()}export{x as component};