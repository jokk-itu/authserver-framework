import{B as e,C as t,D as n,N as r,T as i,U as a,_ as o,b as s,n as c,o as l,y as u,z as d}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as f}from"../chunks/KwGcAJ_j.js";import{n as p,t as m}from"../chunks/qkFCCDTp.js";import{n as h,t as g}from"../chunks/D7JF2y0v.js";var _=u(`<p>The token exchange grant type is used to exchange a token for another one.
        There are several use cases for this, where one can exchange one type of token for another one,
        or decrease/replace authorization of a token.</p> <br/> <p>Token Exchange can happen in two forms: Impersonation or Delegation.</p> <p>A client can impersonate another client by requesting a token exchange,
        and act as the client, and there is no trace of impersonation in the exchanged token.</p> <p>A client can be delegated access from another client, by request a token exchange,
        and link a token to the exchanged token, thereby tracing that the token has been exchanged.</p>`,1),v=u(`<p>Only confidential clients are are eligible for token exchange, as it requires client authentication.</p> <p>Only access_token and id_token can be used as subject, actor and requested tokens.</p> <p>Only tokens from AuthServer are allowed to participate in token exchange.</p> <p>The act claim is not nested, and does not allow for tracing a full transaction of multiple token exchanges.</p> <br/> <p>Validation can be extended by implementing the interface "IExtendedTokenExchangeRequestValidator".</p>`,1),y=u(`<p>If the parameter "grant_type" is passed with value "urn:ietf:params:oauth:grant-type:token-exchange" to the token endpoint, then a subject_token is exchanged for a requested token.</p> <p>The subject_token is used to exchange it for a new token, which is passed in the "access_token" field.
        The specific type of token is defined by the requestor, in the field "requested_token_type",
        and is also set in the response field "issued_token_type".</p> <p>The following is an example HTTP request using token exchange.</p> <!> <p>The following is an example HTTP response using token exchange.</p> <!>`,1),b=u(`<p>If a protected resource receives a token with a lot privileges,
        and the protected resource needs to send it downstream, but less privilege is needed.</p> <p>The protected resource can exchange the token with the least privilege required using token exchange.</p>`,1),x=u(`<p>If a protected resource receives a token that it needs to send downstream, but it is missing required privileges.</p> <p>The protected resource can exchange the token with the required privilege required using token exchange.</p>`,1),S=u(`<p>If an end user needs to impersonate another end user, then audit and authorization can be needed.
        Token delegation can be used, to make sure the actor token is bound to the issued token.
        The request can be made more secure, by setting the "may_act" claim in the subject token, and its value is the subject claim of the actor token.
        This makes sure only the authorized end user can act on another users behalf.</p>`),C=u(`<p>Token exchange supports DPoP binding the issued token.
        The token is bound using the client requesting the token exchange.</p>`),w=u(`<p>Token exchange supports encrypting the issued token, if the requested type is id_token.
        The keys of the client requesting the token exchange, will be used to encrypt the token.</p>`),T=u(`<!> <!> <!> <!> <!> <!> <!> <!> <!> <!>`,1);function E(u,E){e(E,!1);let D=[`Name`,`Description`],O=[[new h(`Token Exchange`,`https://datatracker.ietf.org/doc/html/rfc8693`),new h(`Specification to exchange tokens`)]];c();var k=T();l(`a19h53`,e=>{r(()=>{t.title=`Token Exchange`})});var A=i(k);p(A,{title:`Token Exchange`});var j=n(A,2);m(j,{title:`Introduction`,children:(e,t)=>{var n=_();a(8),o(e,n)},$$slots:{default:!0}});var M=n(j,2);m(M,{title:`Specifications`,children:(e,t)=>{g(e,{title:`Specifications`,tableNumber:1,get headers(){return D},get rowCellDefinitions(){return O}})},$$slots:{default:!0}});var N=n(M,2);m(N,{title:`Restrictions and Extensions`,children:(e,t)=>{var n=v();a(10),o(e,n)},$$slots:{default:!0}});var P=n(N,2);m(P,{title:`Token endpoint`,children:(e,t)=>{var r=y(),c=n(i(r),6);f(c,{children:(e,t)=>{a();var n=s();n.nodeValue=`
POST /connect/token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=eyJhbGciOiJSUzI1NiIsImtpZCI...
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&requested_token_type=urn:ietf:params:oauth:token-type:access_token
&scope=account:update%20account:delete
&resource=https%3A%2F%2Fapi-one.protectedresource.dk
&resource=https%3A%2F%2Fapi-two.protectedresource.dk
`,o(e,n)},$$slots:{default:!0}});var l=n(c,4);f(l,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Cache-Control: no-cache, no-store

{
  "access_token":"eyJhbGciOiJSUzI1NiIsImtpZCI...",
  "expires_in": 300,
  "scope": "account:update account:delete",
  "token_type": "Bearer",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
}
`,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}});var F=n(P,2);m(F,{title:`Decrease access`,children:(e,t)=>{var n=b();a(2),o(e,n)},$$slots:{default:!0}});var I=n(F,2);m(I,{title:`Create access`,children:(e,t)=>{var n=x();a(2),o(e,n)},$$slots:{default:!0}});var L=n(I,2);m(L,{title:`Impersonating an end user`,children:(e,t)=>{var n=S();o(e,n)},$$slots:{default:!0}});var R=n(L,2);m(R,{title:`DPoP bound exchanged token`,children:(e,t)=>{var n=C();o(e,n)},$$slots:{default:!0}});var z=n(R,2);m(z,{title:`Id token encryption`,children:(e,t)=>{var n=w();o(e,n)},$$slots:{default:!0}}),o(u,k),d()}export{E as component};