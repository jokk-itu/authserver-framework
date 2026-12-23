import{B as e,C as t,D as n,N as r,T as i,U as a,_ as o,b as s,n as c,o as l,y as u,z as d}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as f}from"../chunks/KwGcAJ_j.js";import{t as p}from"../chunks/CgykUth7.js";import{n as m,t as h}from"../chunks/qkFCCDTp.js";import{n as g,t as _}from"../chunks/D7JF2y0v.js";var v=u(`<p>PKCE which is short for Proof Key for Code Exchange, is used to mitigate the risks of code exchanges, such as authorization codes and device codes.
        It works by the client creating a secret, which is hashed, and send along the initial authentication request.
        Then the secret is sent along the token request,
        and the authorization server verifies the secret hashed is equal to the hash from the initial authentication request.</p> <br/> <p>The proof key protects the client against malicious actors, who successfully intercepts codes and redeems them for a token.
        This is because the malicous actor is not in possession of the code_verifier, and the token request will therefore fail.</p>`,1),y=u(`<p>The code_challenge_method "plain" is not supported, as that would expose the code_verifier value and make the Proof Key useless.</p>`),b=u(`<p>The flow starts by the client generating a secret using a cryptographically strong random generator.</p> <p>The secret must be unique for each authentication request, and not reused.</p> <p>Then the secret is hashed using one of the supported code_challenge_methods, e.g. S256 which uses SHA256.</p> <!> <br/> <p>The following example shows an initial authentication request.</p> <!> <p>The following example shows the token request.</p> <!>`,1),x=u(`<!> <!> <!> <!>`,1);function S(u,S){e(S,!1);let C=[`Name`,`Description`],w=[[new g(`OAuth2.1`,`https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/`),new g(`Core specification for OAuth`)],[new g(`OAuth Discovery Metadata`,`https://datatracker.ietf.org/doc/html/rfc8414`),new g(`Core specification for OAuth discovery metadata`)]];c();var T=x();l(`37b7hf`,e=>{r(()=>{t.title=`Proof Key for Code Exchange`})});var E=i(T);m(E,{title:`Proof Key for Code Exchange`});var D=n(E,2);h(D,{title:`Introduction`,children:(e,t)=>{var n=v();a(4),o(e,n)},$$slots:{default:!0}});var O=n(D,2);h(O,{title:`Specifications`,children:(e,t)=>{_(e,{title:`Specifications`,tableNumber:1,get headers(){return C},get rowCellDefinitions(){return w}})},$$slots:{default:!0}});var k=n(O,2);h(k,{title:`Proof Key`,children:(e,t)=>{var r=b(),c=n(i(r),6);p(c,{children:(e,t)=>{var n=y();o(e,n)},$$slots:{default:!0}});var l=n(c,6);f(l,{children:(e,t)=>{a();var n=s();n.nodeValue=`
POST /connect/authorize HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded

code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
&code_challenge_method=S256
        `,o(e,n)},$$slots:{default:!0}});var u=n(l,4);f(u,{children:(e,t)=>{a();var n=s();n.nodeValue=`
POST /connect/token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=authorization_code
&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
        `,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}}),o(u,T),d()}export{S as component};