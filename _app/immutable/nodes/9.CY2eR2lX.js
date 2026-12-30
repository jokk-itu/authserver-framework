import{B as e,C as t,D as n,N as r,T as i,U as a,_ as o,b as s,n as c,o as l,y as u,z as d}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as f}from"../chunks/KwGcAJ_j.js";import{t as p}from"../chunks/CgykUth7.js";import{n as m,t as h}from"../chunks/qkFCCDTp.js";import{n as g,t as _}from"../chunks/D7JF2y0v.js";var v=u(`<p>The client can authenticate itself when requesting endpoints, through a
        backchannel, for example at the token endpoint.</p> <p>Authentication is grouped into either using shared secrets, or using
        public key cryptography.</p>`,1),y=u(`<p>Authenticate using the HTTP Authorization header, using the basic schema.</p> <p>The header contains the client id as the username and the client secret as the password.</p> <p>The combination of client id and secret is afterwards base64 encoded.</p> <p>The following example is for the token endpoint. The client id is s6BhdRkqt3 and the client secret is gX1fBat3bV.</p> <!>`,1),b=u(`<p>Authenticate using the HTTP body. The body contains the client id and the client secret.</p> <p>The following example is for the token endpoint.</p> <!>`,1),x=u(`<p>The client secret must be shared between the client and AuthServer for client secret JWT to work.
            AuthServer does not support this, because secrets are hashed.</p>`),S=u(`<p>Authenticate using the HTTP body. The body contains the client assertion type, the client assertion and optionally the client id.</p> <p>The token must be signed, and can optionally be encrypted.</p> <p>The following example is for the token endpoint.</p> <!> <p>The following table describes the possible claims in the token.</p> <!>`,1),C=u(`<!> <!> <!> <!> <!> <!> <!>`,1);function w(u,w){e(w,!1);let T=[`Name`,`Description`],E=[[new g(`OAuth2.1`,`https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/`),new g(`Core specification for OAuth`)],[new g(`OpenId Connect`,`https://openid.net/specs/openid-connect-core-1_0.html`),new g(`Core specification for OpenId Connect`)],[new g(`JWT Assertion framework`,`https://datatracker.ietf.org/doc/rfc7523/`),new g(`Specification for JWT assertions`)],[new g(`Assertion framework`,`https://datatracker.ietf.org/doc/rfc7521/`),new g(`Specification for OAuth assertions`)]],D=[`Name`,`Description`],O=[[new g(`iss`),new g(`Required. Issuer of the token, must be the client id`)],[new g(`sub`),new g(`Required. Subject of the token, must be the client id`)],[new g(`aud`),new g(`Required. Audience of the token, must be the endpoint where the client is authenticating`)],[new g(`jti`),new g(`Required. Unique id of the token`)],[new g(`exp`),new g(`Required. Expiration time of the token`)],[new g(`iat`),new g(`Optional. Time at which the token was issued`)],[new g(`typ`),new g(`Required. Type of token, which must be: client-authentication+jwt`)]];c();var k=C();l(`1emw62s`,e=>{r(()=>{t.title=`Client Authentication`})});var A=i(k);m(A,{title:`Client Authentication`});var j=n(A,2);h(j,{title:`Introduction`,children:(e,t)=>{var n=v();a(2),o(e,n)},$$slots:{default:!0}});var M=n(j,2);h(M,{title:`Specifications`,children:(e,t)=>{_(e,{title:`Specifications`,tableNumber:1,get headers(){return T},get rowCellDefinitions(){return E}})},$$slots:{default:!0}});var N=n(M,2);h(N,{title:`Client Secret Basic`,children:(e,t)=>{var r=y(),c=n(i(r),8);f(c,{children:(e,t)=>{a();var n=s();n.nodeValue=`
POST /token HTTP/1.1
Host: idp.authserver.dk
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&scope=weather:read
        `,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}});var P=n(N,2);h(P,{title:`Client Secret Post`,children:(e,t)=>{var r=b(),c=n(i(r),4);f(c,{children:(e,t)=>{a();var n=s();n.nodeValue=`
POST /token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&scope=weather:read&
client_id=s6BhdRkqt3&client_secret=gX1fBat3bV
        `,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}});var F=n(P,2);h(F,{title:`Client Secret JWT`,children:(e,t)=>{p(e,{children:(e,t)=>{var n=x();o(e,n)},$$slots:{default:!0}})},$$slots:{default:!0}});var I=n(F,2);h(I,{title:`Private key JWT`,children:(e,t)=>{var r=S(),c=n(i(r),6);f(c,{children:(e,t)=>{a();var n=s();n.nodeValue=`
POST /token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&
scope=weather:read&
client_id=s6BhdRkqt3&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&
client_assertion=eyJ0eXAiOiJKV1QiLCJh...82U
        `,o(e,n)},$$slots:{default:!0}});var l=n(c,4);_(l,{title:`Private key JWT claims`,tableNumber:2,get headers(){return D},get rowCellDefinitions(){return O}}),o(e,r)},$$slots:{default:!0}}),o(u,k),d()}export{w as component};