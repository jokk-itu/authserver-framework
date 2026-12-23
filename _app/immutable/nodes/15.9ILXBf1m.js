import{f as d,a,t as l}from"../chunks/BHF9wNqu.js";import"../chunks/CU9afjlv.js";import{p as k,f as T,a as H,e as J,s as t,$ as W,n as o}from"../chunks/DL6eumzt.js";import{h as A}from"../chunks/DMOXgEdX.js";import{i as C}from"../chunks/DQgLNG-F.js";import{C as p}from"../chunks/DbZgjyKz.js";import{P as D,S as b}from"../chunks/C3UgRdqy.js";import{T as y,R as r}from"../chunks/4YLJMDwf.js";import{W as G}from"../chunks/OSjzcDu7.js";var N=d("<p>Authorization requests are normally exposed and susceptible to parameters being changed between the client and the identity provider. For example at the autorize endpoint.</p> <p>This can be remediated by passing all parameters in a JWT instead. This offers integrity guarantee, and optionally encryption.</p> <p>It is possible to pass parameters as a JWT directly, or passing a reference.</p>",1),V=d('<p>The JWT is also named a "Request object" and contains all of the parameters, which would normally have been passed.</p> <p>The request must also contain the client_id parameter, and must match the "Request Object" client_id.</p> <br/> <p>The following table describes values of important fields in the "Request Object"</p> <!> <br/> <p>The following example shows a signed request object where authorization claims are omitted.</p> <!>',1),B=d(`<p>It is recommended by the Identity Provider to secure itself against DoS attacks through timeouts and response size limitations when requesting the request_uri endpoint.
            There is a default timeout and response size limit in AuthServer, which is customizable.</p>`),E=d('<p>The "Request Object" can be passed as a value using the "request" parameter or as a reference using the "request_uri" parameter.</p> <p>The value of "request" must be a valid JWT.</p> <br/> <p>If the request_uri references a "Request Object" at the client, then the request_uri must be a URI.</p> <p>If the request_uri was provided to the client by the identity provider, then it must be a URN. As is the case for the pushed authorization flow.</p> <br/> <p>It can be useful for clients to pass a reference at the authorize endpoint, if networks are slow.</p> <p>Other flows do not allow references, such as pushed authorization, where request size should not be an issue.</p> <br/> <p>The following example shows an HTTP request at the authorize endpoint, passing a "Request Object" as a value.</p> <!> <br/> <p>The following example shows an HTTP request at the authorize endpoint, passing a reference to a "Request Object"</p> <!> <br/> <p>The request_uri endpoint must be HTTPS and use the GET method. It must have the content-type "application/oauth-authz-req+jwt" and its content must be a valid "Request Object".</p> <p>It must also be registered at the client, but without query or fragment parameters. This enables the request_uri to be dynamic and shortlived using query or fragment parameters.</p> <!> <br/> <p>The following example shows an HTTP request at the request_uri endpoint.</p> <!> <br/> <p>The following example shows an HTTP response at the request_uri endpoint.</p> <!>',1),F=d("<!> <!> <!> <!> <!>",1);function te(R,j){k(j,!1);let P=["Name","Description"],x=[[new r("JWT-Secured Authorization Request","https://datatracker.ietf.org/doc/html/rfc9101"),new r("Specification to secure authorization requests using JWT")]],I=["Name","Description"],O=[[new r("typ"),new r('The typ header must have value "oauth-authz-req+jwt"')],[new r("aud"),new r("The aud claim must have the value of the issuer field in the server metadata")],[new r("iss"),new r("The iss claim must have the value of the client_id")],[new r("sub"),new r("The sub claim must have the value of the client_id")]];C();var q=F();A("1jih5in",n=>{J(()=>{W.title="JWT-Secured Authorization Request"})});var $=T(q);D($,{title:"JWT-Secured Authorization Request"});var _=t($,2);b(_,{title:"Introduction",children:(n,v)=>{var i=N();o(4),a(n,i)},$$slots:{default:!0}});var g=t(_,2);b(g,{title:"Specifications",children:(n,v)=>{y(n,{title:"Specifications",tableNumber:1,get headers(){return P},get rowCellDefinitions(){return x}})},$$slots:{default:!0}});var z=t(g,2);b(z,{title:"Request Object",children:(n,v)=>{var i=V(),u=t(T(i),8);y(u,{title:"Request Object fields",tableNumber:2,get headers(){return I},get rowCellDefinitions(){return O}});var h=t(u,6);p(h,{children:(c,w)=>{o();var f=l();f.nodeValue=`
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
        `,a(c,f)},$$slots:{default:!0}}),a(n,i)},$$slots:{default:!0}});var S=t(z,2);b(S,{title:"Authorization",children:(n,v)=>{var i=E(),u=t(T(i),20);p(u,{children:(s,m)=>{o();var e=l();e.nodeValue=`
GET /connect/authorize?client_id=s6BhdRkqt3&request=eyJhbGci... HTTP/1.1
Host: idp.authserver.dk
        `,a(s,e)},$$slots:{default:!0}});var h=t(u,6);p(h,{children:(s,m)=>{o();var e=l();e.nodeValue=`
GET /connect/authorize?client_id=s6BhdRkqt3&request_uri=https%3A%2F%2Fwebapp.authserver.dk%2Frequest.jwt%239310d2f9-b1f8-4e20-a358-bf3a5e4fe480
Host: idp.authserver.dk
        `,a(s,e)},$$slots:{default:!0}});var c=t(h,8);G(c,{children:(s,m)=>{var e=B();a(s,e)},$$slots:{default:!0}});var w=t(c,6);p(w,{children:(s,m)=>{o();var e=l();e.nodeValue=`
GET /request.jwt%239310d2f9-b1f8-4e20-a358-bf3a5e4fe480
Host: webapp.authserver.dk
Accept: application/oauth-authz-req+jwt
        `,a(s,e)},$$slots:{default:!0}});var f=t(w,6);p(f,{children:(s,m)=>{o();var e=l();e.nodeValue=`
HTTP/1.1 200 OK
Content-Type: application/oauth-authz-req+jwt

eyJhbGciOiJSUzI1NiIsImtpZCI6Ims...
        `,a(s,e)},$$slots:{default:!0}}),a(n,i)},$$slots:{default:!0}}),a(R,q),H()}export{te as component};
