import{f as l,a as i,t as k}from"../chunks/BHF9wNqu.js";import"../chunks/CU9afjlv.js";import{p as K,f as y,a as E,e as H,s as t,$ as J,n as g}from"../chunks/DL6eumzt.js";import{h as R}from"../chunks/DMOXgEdX.js";import{i as W}from"../chunks/DQgLNG-F.js";import{C as m}from"../chunks/DbZgjyKz.js";import{P as D,S as s}from"../chunks/C3UgRdqy.js";import{T,R as e}from"../chunks/4YLJMDwf.js";var N=l("<p>The JWKS endpoint returns a JSON document containing public keys used for verifying signatures in tokens, and encrypting tokens.</p>"),j=l("<p>The jwks endpoint is invoked through HTTP using the GET method.</p> <p>The following exmaple is a GET request to the jwks endpoint.</p> <!> <p>The following example is a GET response to the jwks endpoint.</p> <!> <p>The following table describes the fields in the JSON document.</p> <!>",1),O=l("<!> <!> <!> <!>",1);function q(v,b){K(b,!1);let S=["Name","Description"],$=[[new e("JSON Web Key","https://datatracker.ietf.org/doc/html/rfc7517"),new e("Core specification for JSON Web Key")],[new e("JOSE ML-DSA","https://datatracker.ietf.org/doc/html/rfc9964"),new e("Post-Quantum signing specification")]],x=["Name","Description"],_=[[new e("keys"),new e("Array of Json Web Keys")],[new e("kty"),new e("The cryptographic algorithm family, the key can use")],[new e("use"),new e("The usage of the key")],[new e("alg"),new e("The cryptographic algorithm the key can be used with")],[new e("key_ops"),new e("The operations the key can be used with")],[new e("kid"),new e("The unique identifier of the key")],[new e("crv"),new e("The elliptic curve used by the key")],[new e("x"),new e("The base64 x coordinate on the curve")],[new e("y"),new e("The base64 y coordinate on the curve")],[new e("n"),new e("The modulus value used with kty: RSA")],[new e("e"),new e("The exponnent value used with kty: RSA")],[new e("pub"),new e("The public key value used with kty: AKP")],[new e("x5c"),new e("Array of one base64 certificate")],[new e("x5t"),new e("The SHA1 thumpbrint of the certificate")],[new e("x5t#S256"),new e("The SHA256 thumbprint of the certificate")]];W();var c=O();R("l7x5f7",n=>{H(()=>{J.title="JWKS Metadata Endpoint"})});var p=y(c);D(p,{title:"JWKS"});var d=t(p,2);s(d,{title:"Introduction",children:(n,f)=>{var a=N();i(n,a)},$$slots:{default:!0}});var u=t(d,2);s(u,{title:"Specifications",children:(n,f)=>{T(n,{title:"Specifications",tableNumber:1,get headers(){return S},get rowCellDefinitions(){return $}})},$$slots:{default:!0}});var A=t(u,2);s(A,{title:"JWKS Endpoint",children:(n,f)=>{var a=j(),h=t(y(a),4);m(h,{children:(r,C)=>{g();var o=k();o.nodeValue=`
GET /.well-known/jwks HTTP/1.1
Host: idp.authserver.dk
        `,i(r,o)},$$slots:{default:!0}});var w=t(h,4);m(w,{children:(r,C)=>{g();var o=k();o.nodeValue=`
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
        `,i(r,o)},$$slots:{default:!0}});var P=t(w,4);T(P,{title:"JWKS fields",tableNumber:3,get headers(){return x},get rowCellDefinitions(){return _}}),i(n,a)},$$slots:{default:!0}}),i(v,c),E()}export{q as component};
