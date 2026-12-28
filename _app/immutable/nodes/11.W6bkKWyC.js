import{B as e,C as t,D as n,N as r,P as i,T as a,U as o,W as s,_ as c,b as l,i as u,n as d,o as f,w as p,y as m,z as h}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as g}from"../chunks/B5VIv-ZB.js";import{n as _,t as v}from"../chunks/qkFCCDTp.js";import{n as y,t as b}from"../chunks/D7JF2y0v.js";import{t as x}from"../chunks/KwGcAJ_j.js";import"../chunks/D94CYYjM.js";import{t as S}from"../chunks/CgykUth7.js";var C=m(`<p>Device Authorization is used to issue a code, which can be used to exchange tokens at the token endpoint,
        using the device code grant type.</p> <br/> <p>The flow is used for clients which cannot authenticate the end user, for example an app on a smart tv.</p> <p>Upon getting the code from the device authorization endpoint, the end-user is instructed to access the identity provider from another device, where they can authenticate.
        For example through their phone or computer.</p> <p>Simultaneously the app also polls the token endpoint using its own code, and once the end-user has redeemed their code through authentication, the app successfully redeems its own code and receives tokens.</p> <br/> <figure><img class="mx-auto" alt="device authorization flow"/> <figcaption class="text-center">Image 1: Device Authorization flow</figcaption></figure>`,1),w=m(`<p>The client starts by invoking the device authorization endpoint.</p> <p>It receives a device code, which is used to poll the token endpoint, until the identity provider returns that the authorization attempt has failed or successfully and tokens are returned.</p> <p>It also receives a user, which is used by the end user to authenticate at the identity provider, through another device, such as a computer or a phone.</p> <br/> <!> <br/> <p>The endpoint supports DPoP, and can prove possession from authorization to the token endpoint.</p> <p>The endpoint supports client authentication for public and confidential clients.</p> <br/> <!> <br/> <p>The following HTTP request is an example of the device authorization endpoint.</p> <!> <br/> <p>The following HTTP response is an example of the device authorization endpoint.</p> <!> <br/> <p>The following HTTP resposne is an example of a failure at the device authorization endpoint,
        where the client does not request the openid scope.</p> <!>`,1),T=m(`<p>Once the end user has the user code, they have to navigate to the device endpoint on their secondary device and authenticate.</p> <!>`,1),E=m(`<p>Once the client has requested the device authorization endpoint successfully, it receives a device code.</p> <p>It starts polling the token endpoint, using the device code grant type, and polls in the interval returned from the device authorization endpoint.
        Default is every 5 seconds.</p> <br/> <p>The following HTTP request is an example of a polling request at the token endpoint.</p> <!> <br/> <p>The following HTTP response ia an example of a pending polling response at the token endpoint.</p> <!> <br/> <p>The following HTTP response is an example of a successfull polling response at the token endpoint.</p> <!> <br/> <p>The following HTTP response is an example of a failed polling response at the token endpoint.</p> <!>`,1),D=m(`<!> <!> <!> <!> <!> <!>`,1);function O(m,O){e(O,!1);let k=[`Name`,`Description`],A=[[new y(`Device Authorization`,`https://datatracker.ietf.org/doc/html/rfc8628`),new y(`Specification for device authorization`)]],j=[`Name`,`Description`],M=[[new y(`code_challenge`),new y(`Hash of random string used to verify the requester between authorization and token endpoints. This is required.`)],[new y(`code_challenge_method`),new y(`Name of the hashing method used for the code_challenge. This is required.`)],[new y(`nonce`),new y(`Cryptographically random value. This is required.`)],[new y(`grant_id`),new y(`The id of a previous grant, used to merge or replace consent. This is optional.`)],[new y(`grant_management_action`),new y(`The grant action performed when the end-user authenticates. This is optional.`)],[new y(`authorization_details`),new y(`Fine grained authorization used by resources. This is optional.`)],[new y(`scope`),new y(`Space delimited scopes. This is required.`)],[new y(`acr_values`),new y(`Space delimited authentication context references. This is optional.`)],[new y(`resource`),new y(`URL of protected resource that is the audience of the access token. This is required.`)]],N=[`Name`,`Description`],P=[[new y(`device_code`),new y(`The code the client uses when polling the token endpoint.`)],[new y(`user_code`),new y(`The code the end-user redeems when authenticating.`)],[new y(`verification_uri`),new y(`The URL the end-user navigates to authenticate.`)],[new y(`verification_uri_complete`),new y(`The URL with user_code the end-user navigates to authenticate.`)],[new y(`expires_in`),new y(`The amount of seconds until the token expires, from the issued time.`)],[new y(`interval`),new y(`The interval in seconds the client waits between polling attempts at the token endpoint.`)]];d();var F=D();f(`bvsboe`,e=>{r(()=>{t.title=`Device Authorization`})});var I=a(F);_(I,{title:`Device Authorization`});var L=n(I,2);v(L,{title:`Introduction`,children:(e,t)=>{var r=C(),l=n(a(r),12),d=p(l);o(2),s(l),i(e=>u(d,`src`,e),[()=>g(`device-authorization.png`)]),c(e,r)},$$slots:{default:!0}});var R=n(L,2);v(R,{title:`Specifications`,children:(e,t)=>{b(e,{title:`Specifications`,tableNumber:1,get headers(){return k},get rowCellDefinitions(){return A}})},$$slots:{default:!0}});var z=n(R,2);v(z,{title:`Device Authorization Endpoint`,children:(e,t)=>{var r=w(),i=n(a(r),8);b(i,{title:`Device Authorization request parameters`,tableNumber:2,get headers(){return j},get rowCellDefinitions(){return M}});var s=n(i,10);b(s,{title:`Device Authorzation response parameters`,tableNumber:3,get headers(){return N},get rowCellDefinitions(){return P}});var u=n(s,6);x(u,{children:(e,t)=>{o();var n=l();n.nodeValue=`
POST /connect/device-authorization HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

code_challenge=cf4957ce5fea8d2fdf0ab6edb93b78331c15c1e94fb052
&code_challenge_method=S256
&nonce=0ad740f0794057ab635a80590907e8b5
&scope=openid%20account:delete
&resource=https://api.authserver.dk
&client_id=3a2e766d-ba78-47f5-9daa-1f3f106a5aa3
        `,c(e,n)},$$slots:{default:!0}});var d=n(u,6);x(d,{children:(e,t)=>{o();var n=l();n.nodeValue=`
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Cache-Control: no-cache, no-store

{
  "device_code":"2YotnFZFEjr1zCsicMWpAA",
  "user_code":"AUPFLMQE",
  "verification_uri":"https://idp.authserver.dk/device",
  "verification_uri_complete":"https://idp.authserver.dk/device?user_code=AUPFLMQE",
  "expires_in":300,
  "interval":5
}
        `,c(e,n)},$$slots:{default:!0}});var f=n(d,6);x(f,{children:(e,t)=>{o();var n=l();n.nodeValue=`
HTTP/1.1 400 BadRequest
Content-Type: application/json;charset=UTF-8
Cache-Control: no-cache, no-store

{
  "error":"invalid_scope",
  "error_description":"openid is required"
}
        `,c(e,n)},$$slots:{default:!0}}),c(e,r)},$$slots:{default:!0}});var B=n(z,2);v(B,{title:`Redeeming the user code`,children:(e,t)=>{var r=T(),i=n(a(r),2);S(i,{children:(e,t)=>{o();var n=l(`The device endpoint is custom, and needs to be implemented by you. It must allow the end user to authenticate, like at the authorize endpoint during the authorization code grant type.`);c(e,n)},$$slots:{default:!0}}),c(e,r)},$$slots:{default:!0}});var V=n(B,2);v(V,{title:`Device Code Grant`,children:(e,t)=>{var r=E(),i=n(a(r),8);x(i,{children:(e,t)=>{o();var n=l();n.nodeValue=`
POST /connect/token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=urn:ietf:params:oauth:grant-type:device_code
&device_code=2YotnFZFEjr1zCsicMWpAA
        `,c(e,n)},$$slots:{default:!0}});var s=n(i,6);x(s,{children:(e,t)=>{o();var n=l();n.nodeValue=`
HTTP/1.1 400 BadRequest
Content-Type: application/json;charset=UTF-8
Cache-Control: no-cache, no-store

{
  "error":"authorization_pending",
  "error_description":"device authorization is pending"
}
        `,c(e,n)},$$slots:{default:!0}});var u=n(s,6);x(u,{children:(e,t)=>{o();var n=l();n.nodeValue=`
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
        `,c(e,n)},$$slots:{default:!0}});var d=n(u,6);x(d,{children:(e,t)=>{o();var n=l();n.nodeValue=`
HTTP/1.1 400 BadRequest
Content-Type: application/json;charset=UTF-8
Cache-Control: no-cache, no-store

{
  "error":"access_denied",
  "error_description":"end-user has denied the request"
}
        `,c(e,n)},$$slots:{default:!0}}),c(e,r)},$$slots:{default:!0}}),c(m,F),h()}export{O as component};