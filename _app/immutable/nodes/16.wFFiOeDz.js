import{B as e,C as t,D as n,N as r,T as i,U as a,_ as o,b as s,n as c,o as l,y as u,z as d}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as f}from"../chunks/KwGcAJ_j.js";import{n as p,t as m}from"../chunks/qkFCCDTp.js";import{n as h,t as g}from"../chunks/D7JF2y0v.js";var _=u(`<p>The JWKS endpoint returns a JSON document containing public keys used for verifying signatures in tokens, and encrypting tokens.</p>`),v=u(`<p>The jwks endpoint is invoked through HTTP using the GET method.</p> <p>The following exmaple is a GET request to the jwks endpoint.</p> <!> <p>The following example is a GET response to the jwks endpoint.</p> <!> <p>The following table describes the fields in the JSON document.</p> <!>`,1),y=u(`<!> <!> <!> <!>`,1);function b(u,b){e(b,!1);let x=[`Name`,`Description`],S=[[new h(`JSON Web Key`,`https://datatracker.ietf.org/doc/html/rfc7517`),new h(`Core specification for JSON Web Key`)],[new h(`JOSE ML-DSA`,`https://datatracker.ietf.org/doc/html/rfc9964`),new h(`Post-Quantum signing specification`)]],C=[`Name`,`Description`],w=[[new h(`keys`),new h(`Array of Json Web Keys`)],[new h(`kty`),new h(`The cryptographic algorithm family, the key can use`)],[new h(`use`),new h(`The usage of the key`)],[new h(`alg`),new h(`The cryptographic algorithm the key can be used with`)],[new h(`key_ops`),new h(`The operations the key can be used with`)],[new h(`kid`),new h(`The unique identifier of the key`)],[new h(`crv`),new h(`The elliptic curve used by the key`)],[new h(`x`),new h(`The base64 x coordinate on the curve`)],[new h(`y`),new h(`The base64 y coordinate on the curve`)],[new h(`n`),new h(`The modulus value used with kty: RSA`)],[new h(`e`),new h(`The exponnent value used with kty: RSA`)],[new h(`pub`),new h(`The public key value used with kty: AKP`)],[new h(`x5c`),new h(`Array of one base64 certificate`)],[new h(`x5t`),new h(`The SHA1 thumpbrint of the certificate`)],[new h(`x5t#S256`),new h(`The SHA256 thumbprint of the certificate`)]];c();var T=y();l(`l7x5f7`,e=>{r(()=>{t.title=`JWKS Metadata Endpoint`})});var E=i(T);p(E,{title:`JWKS`});var D=n(E,2);m(D,{title:`Introduction`,children:(e,t)=>{var n=_();o(e,n)},$$slots:{default:!0}});var O=n(D,2);m(O,{title:`Specifications`,children:(e,t)=>{g(e,{title:`Specifications`,tableNumber:1,get headers(){return x},get rowCellDefinitions(){return S}})},$$slots:{default:!0}});var k=n(O,2);m(k,{title:`JWKS Endpoint`,children:(e,t)=>{var r=v(),c=n(i(r),4);f(c,{children:(e,t)=>{a();var n=s();n.nodeValue=`
GET /.well-known/jwks HTTP/1.1
Host: idp.authserver.dk
        `,o(e,n)},$$slots:{default:!0}});var l=n(c,4);f(l,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8

{
  "keys": [
    {
      "kty": "EC",
      "use": "enc",
      "crv": "P-256",
      "alg": "ECDH-ES+A128KW",
      "key_ops": ["encryption"],
      "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
      "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
      "kid": "d890e7ed-662b-48c5-8914-c5c58571f8b6"
    },
    {
      "kty":"RSA",
      "use": "sig",
      "alg": "RS256",
      "key_ops": ["verify"],
      "n": "0vx7agoebGcQSuuPi...",
      "e":"AQAB",
      "kid":"b3f74555-ce9f-4dd3-a3fc-9789a77580a9"
    },
    {
      "kty":"AKP",
      "use": "sig",
      "alg": "ML-DSA-44",
      "key_ops": ["verify"],
      "pub": "0vx7agoebGcQSuuPi...",
      "kid":"b3f74555-ce9f-4dd3-a3fc-9789a77580a9"
    },
    {
      "kty":"RSA",
      "use": "sig",
      "alg": "RS256",
      "key_ops": ["verify"],
      "x5t": "3B3CE7C...",
      "x5t#S256": "3612AD8F...",
      "x5c": [ "MIIC+jCCAeKgA..." ],
      "kid":"b3f74555-ce9f-4dd3-a3fc-9789a77580a9"
    },
  ]
}
        `,o(e,n)},$$slots:{default:!0}});var u=n(l,4);g(u,{title:`JWKS fields`,tableNumber:3,get headers(){return C},get rowCellDefinitions(){return w}}),o(e,r)},$$slots:{default:!0}}),o(u,T),d()}export{b as component};