import{B as e,C as t,D as n,N as r,T as i,U as a,_ as o,b as s,n as c,o as l,y as u,z as d}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as f}from"../chunks/KwGcAJ_j.js";import{n as p,t as m}from"../chunks/qkFCCDTp.js";import{n as h,t as g}from"../chunks/D7JF2y0v.js";var _=u(`<p>The grant type "client credentials" is used at the token endpoint, in exchange for an access_token.</p>`),v=u(`<p>If the parameter "grant_type" is passed with value "client_credentials" to the token endpoint, then an access_token is returned.</p> <p>Only confidential clients are eligible for this grant type, as it requires client authentication.</p> <p>The following is an example HTTP request using client credentials and client_secret_basic as client authentication.</p> <!> <p>The following is an example HTTP response using client credentials.</p> <!> <p>The following table describes the request parameters. Client authentication parameters are not listed.</p> <!> <p>The following table describes the response parameters.</p> <!>`,1),y=u(`<!> <!> <!> <!>`,1);function b(u,b){e(b,!1);let x=[`Name`,`Description`],S=[[new h(`OAuth2.1`,`https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/`),new h(`Core specification for OAuth`)],[new h(`Resource Indicators for OAuth 2.0`,`https://datatracker.ietf.org/doc/rfc8707/`),new h(`OAuth specification for resource parameter`)]],C=[`Name`,`Description`],w=[[new h(`grant_type`),new h(`Must be equal to client_credentials. This is required.`)],[new h(`scope`),new h(`Space delimited scopes. This is required.`)],[new h(`resource`),new h(`URL of protected resource that is the audience of the access token. This is required.`)]],T=[`Name`,`Description`],E=[[new h(`access_token`),new h(`The access token.`)],[new h(`token_type`),new h(`The schema used in the Authorization HTTP header with the token, when requesting protected resources.`)],[new h(`expires_in`),new h(`The amount of seconds until the token expires, from the issued time.`)],[new h(`scope`),new h(`The scope the token is authorized for. It is equal to the request parameter.`)]];c();var D=y();l(`rphgbg`,e=>{r(()=>{t.title=`Client Credentials Grant`})});var O=i(D);p(O,{title:`Client Credentials`});var k=n(O,2);m(k,{title:`Introduction`,children:(e,t)=>{var n=_();o(e,n)},$$slots:{default:!0}});var A=n(k,2);m(A,{title:`Specifications`,children:(e,t)=>{g(e,{title:`Specifications`,tableNumber:1,get headers(){return x},get rowCellDefinitions(){return S}})},$$slots:{default:!0}});var j=n(A,2);m(j,{title:`Token endpoint`,children:(e,t)=>{var r=v(),c=n(i(r),6);f(c,{children:(e,t)=>{a();var n=s();n.nodeValue=`
POST /connect/token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=client_credentials
&scope=account:update%20account:delete
&resource=https%3A%2F%2Fapi-one.protectedresource.dk
&resource=https%3A%2F%2Fapi-two.protectedresource.dk
&authorization_details=%5B%7B%22type%3A%22%3A%20%22payment%22%2C%22locations
%22%3A%20%5B%22banking.authserver.dk%22%5D%2C%22currency
%22%3A%20%22DKK%22%2C%22amount%22%3A%20%22100%2C00%22%2C%22from_account
%22%3A%20%2257b91613-d9af-48cc-83e8-c6a7ab967d15%22%2C%22to_account
%22%3A%20%2243ef445b-202c-4f73-8cab-795900bf0f84%22%7D%5D
        `,o(e,n)},$$slots:{default:!0}});var l=n(c,4);f(l,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache, no-store

{
  "access_token": "eyJhbGciO...ssw56c",
  "token_type": "Bearer",
  "expires_in": 300,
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
        `,o(e,n)},$$slots:{default:!0}});var u=n(l,4);g(u,{title:`Request parameters`,tableNumber:2,get headers(){return C},get rowCellDefinitions(){return w}});var d=n(u,4);g(d,{title:`Response parameters`,tableNumber:3,get headers(){return T},get rowCellDefinitions(){return E}}),o(e,r)},$$slots:{default:!0}}),o(u,D),d()}export{b as component};