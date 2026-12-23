import{B as e,C as t,D as n,N as r,T as i,U as a,_ as o,b as s,n as c,o as l,y as u,z as d}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as f}from"../chunks/KwGcAJ_j.js";import{n as p,t as m}from"../chunks/qkFCCDTp.js";import{n as h,t as g}from"../chunks/D7JF2y0v.js";import{t as _}from"../chunks/CIoYV3CB.js";var v=u(`<p>Authorization requests are normally exposed and susceptible to parameters being changed between the client and the identity provider. For example at the autorize endpoint.</p> <p>This can be remediated by passing all parameters in a JWT instead. This offers integrity guarantee, and optionally encryption.</p> <p>It is possible to pass parameters as a JWT directly, or passing a reference.</p>`,1),y=u(`<p>The JWT is also named a "Request object" and contains all of the parameters, which would normally have been passed.</p> <p>The request must also contain the client_id parameter, and must match the "Request Object" client_id.</p> <br/> <p>The following table describes values of important fields in the "Request Object"</p> <!> <br/> <p>The following example shows a signed request object where authorization claims are omitted.</p> <!>`,1),b=u(`<p>It is recommended by the Identity Provider to secure itself against DoS attacks through timeouts and response size limitations when requesting the request_uri endpoint.
            There is a default timeout and response size limit in AuthServer, which is customizable.</p>`),x=u(`<p>The "Request Object" can be passed as a value using the "request" parameter or as a reference using the "request_uri" parameter.</p> <p>The value of "request" must be a valid JWT.</p> <br/> <p>If the request_uri references a "Request Object" at the client, then the request_uri must be a URI.</p> <p>If the request_uri was provided to the client by the identity provider, then it must be a URN. As is the case for the pushed authorization flow.</p> <br/> <p>It can be useful for clients to pass a reference at the authorize endpoint, if networks are slow.</p> <p>Other flows do not allow references, such as pushed authorization, where request size should not be an issue.</p> <br/> <p>The following example shows an HTTP request at the authorize endpoint, passing a "Request Object" as a value.</p> <!> <br/> <p>The following example shows an HTTP request at the authorize endpoint, passing a reference to a "Request Object"</p> <!> <br/> <p>The request_uri endpoint must be HTTPS and use the GET method. It must have the content-type "application/oauth-authz-req+jwt" and its content must be a valid "Request Object".</p> <p>It must also be registered at the client, but without query or fragment parameters. This enables the request_uri to be dynamic and shortlived using query or fragment parameters.</p> <!> <br/> <p>The following example shows an HTTP request at the request_uri endpoint.</p> <!> <br/> <p>The following example shows an HTTP response at the request_uri endpoint.</p> <!>`,1),S=u(`<!> <!> <!> <!> <!>`,1);function C(u,C){e(C,!1);let w=[`Name`,`Description`],T=[[new h(`JWT-Secured Authorization Request`,`https://datatracker.ietf.org/doc/html/rfc9101`),new h(`Specification to secure authorization requests using JWT`)]],E=[`Name`,`Description`],D=[[new h(`typ`),new h(`The typ header must have value "oauth-authz-req+jwt"`)],[new h(`aud`),new h(`The aud claim must have the value of the issuer field in the server metadata`)],[new h(`iss`),new h(`The iss claim must have the value of the client_id`)],[new h(`sub`),new h(`The sub claim must have the value of the client_id`)]];c();var O=S();l(`1jih5in`,e=>{r(()=>{t.title=`JWT-Secured Authorization Request`})});var k=i(O);p(k,{title:`JWT-Secured Authorization Request`});var A=n(k,2);m(A,{title:`Introduction`,children:(e,t)=>{var n=v();a(4),o(e,n)},$$slots:{default:!0}});var j=n(A,2);m(j,{title:`Specifications`,children:(e,t)=>{g(e,{title:`Specifications`,tableNumber:1,get headers(){return w},get rowCellDefinitions(){return T}})},$$slots:{default:!0}});var M=n(j,2);m(M,{title:`Request Object`,children:(e,t)=>{var r=y(),c=n(i(r),8);g(c,{title:`Request Object fields`,tableNumber:2,get headers(){return E},get rowCellDefinitions(){return D}});var l=n(c,6);f(l,{children:(e,t)=>{a();var n=s();n.nodeValue=`
{
  "alg": "RS256",
  "kid": "1a79aa10-842e-400a-9457-5c673f9a7e58",
  "typ": "oauth-authz-req+jwt"
}
.
{
  "aud": "https://idp.authserver.dk",
  "iss": "e02d12db-b7cc-4880-8ac0-e0ee8c25dd5c",
  "exp": 1798063081,
  "iat": 1798063051,
  "nbf": 1798063051,
  "client_id": "e02d12db-b7cc-4880-8ac0-e0ee8c25dd5c",
  "sub": "e02d12db-b7cc-4880-8ac0-e0ee8c25dd5c"
}
        `,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}});var N=n(M,2);m(N,{title:`Authorization`,children:(e,t)=>{var r=x(),c=n(i(r),20);f(c,{children:(e,t)=>{a();var n=s();n.nodeValue=`
GET /connect/authorize?client_id=s6BhdRkqt3&request=eyJhbGci... HTTP/1.1
Host: idp.authserver.dk
        `,o(e,n)},$$slots:{default:!0}});var l=n(c,6);f(l,{children:(e,t)=>{a();var n=s();n.nodeValue=`
GET /connect/authorize?client_id=s6BhdRkqt3&request_uri=https%3A%2F%2Fwebapp.authserver.dk%2Frequest.jwt%239310d2f9-b1f8-4e20-a358-bf3a5e4fe480
Host: idp.authserver.dk
        `,o(e,n)},$$slots:{default:!0}});var u=n(l,8);_(u,{children:(e,t)=>{var n=b();o(e,n)},$$slots:{default:!0}});var d=n(u,6);f(d,{children:(e,t)=>{a();var n=s();n.nodeValue=`
GET /request.jwt%239310d2f9-b1f8-4e20-a358-bf3a5e4fe480
Host: webapp.authserver.dk
Accept: application/oauth-authz-req+jwt
        `,o(e,n)},$$slots:{default:!0}});var p=n(d,6);f(p,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 200 OK
Content-Type: application/oauth-authz-req+jwt

eyJhbGciOiJSUzI1NiIsImtpZCI6Ims...
        `,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}}),o(u,O),d()}export{C as component};