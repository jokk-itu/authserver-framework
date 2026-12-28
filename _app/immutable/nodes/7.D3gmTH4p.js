import{B as e,C as t,D as n,N as r,P as i,T as a,U as o,W as s,_ as c,b as l,i as u,n as d,o as f,w as p,y as m,z as h}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as g}from"../chunks/B5VIv-ZB.js";import"../chunks/D94CYYjM.js";import{t as _}from"../chunks/KwGcAJ_j.js";import{n as v,t as y}from"../chunks/qkFCCDTp.js";import{n as b,t as x}from"../chunks/D7JF2y0v.js";var S=m(`<p>The authorization code grant type is used to exchange a code for an access token,
        id token and optional refresh token.</p> <br/> <p>The following image shows the authorization code flow, from authenticating at the authorize endpoint,
        to exchanging the authorization code for tokens.</p> <figure><img class="mx-auto" alt="authorization code flow"/> <figcaption class="text-center">Image 1: Authorization Code flow</figcaption></figure>`,1),C=m(`<p>Triggering the authorization code flow starts at the authorize endpoint,
        by requesting with the parameter "response_type" and value "code".</p> <p>The code returned from the IdentityProvider is encrypted,
        and contains information related to the original request,
        such that it can be validated and correlated to the token request.</p> <p>For example, it contains the redirect_uri, code_challenge, dpop_jkt and more.</p> <br/> <p>The following HTTP example shows an authorize request with the response_type.
        The example is not complete to better illustrate the flow.</p> <!> <p>The following HTTP example shows an authorize response with a code.
        The example is not complete to better illustrate the flow.</p> <!>`,1),w=m(`<p>The returned code is then used in the subsequent token request, in exchange for tokens.</p> <br/> <p>The following HTTP example shows a token request using the code from the identity provider.
        The example is not complete to better illustrate the flow.</p> <!> <p>The following HTTP example shows a token response containing tokens exchanged from an authoriazation_code.
        The example is not complete to better illustrate the flow.</p> <!>`,1),T=m(`<!> <!> <!> <!> <!>`,1);function E(m,E){e(E,!1);let D=[`Name`,`Description`],O=[[new b(`OAuth2.1`,`https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/`),new b(`Core specification for OAuth`)],[new b(`OpenId Connect Core`,`https://openid.net/specs/openid-connect-core-1_0.html`),new b(`Core specification for OpenId Connect`)]];d();var k=T();f(`f2gtqf`,e=>{r(()=>{t.title=`Authorization Code Grant`})});var A=a(k);v(A,{title:`Authorization Code`});var j=n(A,2);y(j,{title:`Introduction`,children:(e,t)=>{var r=S(),l=n(a(r),6),d=p(l);o(2),s(l),i(e=>u(d,`src`,e),[()=>g(`authorization-code.png`)]),c(e,r)},$$slots:{default:!0}});var M=n(j,2);y(M,{title:`Specifications`,children:(e,t)=>{x(e,{title:`Specifications`,tableNumber:1,get headers(){return D},get rowCellDefinitions(){return O}})},$$slots:{default:!0}});var N=n(M,2);y(N,{title:`Authorize Endpoint`,children:(e,t)=>{var r=C(),i=n(a(r),10);_(i,{children:(e,t)=>{o();var n=l();n.nodeValue=`
GET /connect/authorize?response_type=code HTTP/1.1
Host: idp.authserver.dk
        `,c(e,n)},$$slots:{default:!0}});var s=n(i,4);_(s,{children:(e,t)=>{o();var n=l();n.nodeValue=`
HTTP/1.1 303 SeeOther
Location: https://web-client.authserver.dk/callback?code=SplxlOBeZQQYbYS6WxSbIA
        `,c(e,n)},$$slots:{default:!0}}),c(e,r)},$$slots:{default:!0}});var P=n(N,2);y(P,{title:`Token Endpoint`,children:(e,t)=>{var r=w(),i=n(a(r),6);_(i,{children:(e,t)=>{o();var n=l();n.nodeValue=`
POST /connect/token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=authorization_code
&code=SplxlOBeZQQYbYS6WxSbIA
        `,c(e,n)},$$slots:{default:!0}});var s=n(i,4);_(s,{children:(e,t)=>{o();var n=l();n.nodeValue=`
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Cache-Control: no-cache, no-store

{
  "access_token":"2YotnFZFEjr1zCsicMWpAA",
  "token_type":"Bearer",
  "expires_in":3600,
  "id_token":"eyJhbGciOiJSUzI1NiIsImtpZCI...",
  "grant_id":"78FF77E8-F146-4F37-9C28-5FD0BC936980",
  "scope": "account:update account:delete",
  "authorization_details": [
    {
      "type:": "payment",
      "locations": ["banking.authserver.dk"],
      "currency": "DKK",
      "amount": "100,00",
      "from_account": "57b91613-d9af-48cc-83e8-c6a7ab967d15",
      "to_account": "43ef445b-202c-4f73-8cab-795900bf0f84"
    }
  ]
}
        `,c(e,n)},$$slots:{default:!0}}),c(e,r)},$$slots:{default:!0}}),c(m,k),h()}export{E as component};