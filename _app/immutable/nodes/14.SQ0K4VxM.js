import{f as w,a as r,t as d}from"../chunks/BHF9wNqu.js";import"../chunks/CU9afjlv.js";import{p as Q,f as $,a as j,e as K,s as n,$ as B,n as l}from"../chunks/DL6eumzt.js";import{h as W}from"../chunks/DMOXgEdX.js";import{i as J}from"../chunks/DQgLNG-F.js";import{C as c}from"../chunks/DbZgjyKz.js";import{I as L}from"../chunks/CuMYCe1t.js";import{P as Z,S as T}from"../chunks/C3UgRdqy.js";import{T as m,R as e}from"../chunks/4YLJMDwf.js";var X=w(`<p>A grant is proof of an end-user authenticating and consenting to a client to act on behalf of them.
        The grant can be single use, and when the end-user authenticates again, a new grant is created.</p> <p>Grants can also be re-used, by updating the grant through merging or replacing privileges of the grant.
        It is also possible to have concurrent grants.</p> <p>The grant can be queried and all the associated details are returned, and it is also possible to revoke a grant.</p> <br/> <p>There are use cases such as incremental authorization, where privileges are added to the grant over time as needed.
        Or fine grained grants, where each grant has a small subset of privileges instead of having one large grant.</p>`,1),Y=w(`<p>During authorization it is possible to request a new grant to be created, or reusing an existing grant by replacing or merging privileges.
        The parameters are described in table 2.</p> <br/> <!> <br/> <!>`,1),ee=w(`<p>After authorization and the grant has been created, it is possible to query the grant from an endpoint.
        It can be useful to query the grant to show its content to the end-user
        or programmatically increase or decrease privileges on subsequent authorization requests.
        It can also be used by resources to implement fine-grained authorization.</p> <br/> <p>The endpoint accepts HTTP GET and an id of the grant, which is retrieved when requesting the token endpoint.
        And an access token that requires the scope "grant_management_query" and the token must belong to the grant being queried.</p> <p>Only confidential clients are allowed to request the endpoint, as it requires client authentication.</p> <br/> <p>The request parameters are described in table 3.</p> <br/> <!> <br/> <p>The response parameters are described in table 4 and 5.</p> <br/> <!> <br/> <!> <br/> <p>The following HTTP example shows a request to the endpoint.</p> <!> <br/> <p>The following HTTP example shows an OK response from the endpoint.</p> <!> <br/> <p>The following HTTP example shows a NotFound response from the endpoint.</p> <!> <br/> <p>The following HTTP example shows a Forbidden response from the endpoint.</p> <!>`,1),te=w(`<p>After authorization and the grant has been created, it is possible to revoke the grant from an endpoint.
        It can be useful to revoke the grant when it is no longer of use. It revokes all data associated with the grant.</p> <br/> <p>The endpoint accepts HTTP DELETE and an id of the grant, which is retrieved when requesting the token endpoint.
        And an access token that requires the scope "grant_management_revoke" and the token must belong to the grant being revoked.</p> <p>Only confidential clients are allowed to request the endpoint, as it requires client authentication.</p> <p>The response is HTTP status code 204 no content.</p> <br/> <p>The request parameters are described in table 6.</p> <br/> <!> <br/> <p>The following HTTP example shows a request to the endpoint.</p> <!> <br/> <p>The following HTTP example shows an OK response from the endpoint.</p> <!> <br/> <p>The following HTTP example shows a NotFound response from the endpoint.</p> <!> <br/> <p>The following HTTP example shows a Forbidden response from the endpoint.</p> <!>`,1),ne=w("<!> <!> <!> <!> <!> <!>",1);function he(x,R){Q(R,!1);let z=["Name","Description"],D=[[new e("Grant Management","https://openid.net/specs/oauth-v2-grant-management.html"),new e("Grant Management specification")]],G=["Name","Description"],A=[[new e("grant_id"),new e("Unique identifier of the grant. This is required if a grant is updated.")],[new e("grant_management_action"),new e("Action to perform for the grant. Either create, merge or replace. This is optional.")]],F=["Name","Description"],N=[[new e("grant_id"),new e("Unique identifier of the grant passed as a path parameter. This is required.")]],I=["Name","Description"],U=[[new e("scopes"),new e("Array of scope objects. This is required.")],[new e("claims"),new e("Array of claim types. This is required.")],[new e("authorization_details"),new e("Array of authorization detail type objects. This is optional.")],[new e("created_at"),new e("Unix time in seconds of authorization grant creation. This is required.")],[new e("updated_at"),new e("Unix time in seconds of authorization grant latest update. This is required.")]],E=["Name","Description"],M=[[new e("scopes"),new e("Array of scopes that are allowed to be combined with the resource URI. This is required.")],[new e("resources"),new e("Array of resource URIs that are allowed audiences of tokens associated with the grant. It only contains one URI. This is required.")]],S=["Name","Description"],V=[[new e("grant_id"),new e("Unique identifier of the grant passed as a path parameter. This is required.")]];J();var q=ne();W("1i5z1ly",o=>{K(()=>{B.title="Grant Management"})});var P=$(q);Z(P,{title:"Grant Management"});var y=n(P,2);T(y,{title:"Introduction",children:(o,v)=>{var s=X();l(8),r(o,s)},$$slots:{default:!0}});var H=n(y,2);T(H,{title:"Specifications",children:(o,v)=>{m(o,{title:"Specifications",tableNumber:1,get headers(){return z},get rowCellDefinitions(){return D}})},$$slots:{default:!0}});var k=n(H,2);T(k,{title:"Authorization grant",children:(o,v)=>{var s=Y(),p=n($(s),4);m(p,{title:"Authorization grant request fields",tableNumber:2,get headers(){return G},get rowCellDefinitions(){return A}});var h=n(p,4);L(h,{children:(u,g)=>{l();var f=d("If the grant_management_action is not provided, then the default behaviour is creating a grant.");r(u,f)},$$slots:{default:!0}}),r(o,s)},$$slots:{default:!0}});var C=n(k,2);T(C,{title:"Query grant",children:(o,v)=>{var s=ee(),p=n($(s),14);m(p,{title:"Query grant request fields",tableNumber:3,get headers(){return F},get rowCellDefinitions(){return N}});var h=n(p,8);m(h,{title:"Query grant response fields",tableNumber:4,get headers(){return I},get rowCellDefinitions(){return U}});var u=n(h,4);m(u,{title:"Query grant scope response fields",tableNumber:5,get headers(){return E},get rowCellDefinitions(){return M}});var g=n(u,6);c(g,{children:(t,_)=>{l();var a=d();a.nodeValue=`
GET /connect/grants/6faccb76-08a9-4b7e-ac7d-548c773d98ab HTTP/1.1
Host: idp.authserver.dk
Accept: application/json;charset=UTF-8
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
        `,r(t,a)},$$slots:{default:!0}});var f=n(g,6);c(f,{children:(t,_)=>{l();var a=d();a.nodeValue=`
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Cache-Control: no-cache, no-store

{
  "scopes": [
    {
      "scopes": ["weather:read", "weather:write"],
      "resources": ["weather.authserver.dk"]
    },
    {
      "scopes": ["payment:read"],
      "resources": ["banking.authserver.dk"]
    }
  ],
  "claims": ["name", "given_name", "address"],
  "authorization_details": [
    {
      "type:": "payment",
      "locations": ["banking.authserver.dk"],
      "currency": "DKK",
      "amount": "100,00",
      "from_account": "57b91613-d9af-48cc-83e8-c6a7ab967d15";
      "to_account": "43ef445b-202c-4f73-8cab-795900bf0f84"
    }
  ]
  "created_at": 1751917809,
  "updated_at": 1751917809
}
        `,r(t,a)},$$slots:{default:!0}});var i=n(f,6);c(i,{children:(t,_)=>{l();var a=d();a.nodeValue=`
HTTP/1.1 404 NotFound
Cache-Control: no-cache, no-store  
        `,r(t,a)},$$slots:{default:!0}});var b=n(i,6);c(b,{children:(t,_)=>{l();var a=d();a.nodeValue=`
HTTP/1.1 403 Forbidden
Cache-Control: no-cache, no-store
        `,r(t,a)},$$slots:{default:!0}}),r(o,s)},$$slots:{default:!0}});var O=n(C,2);T(O,{title:"Revoke grant",children:(o,v)=>{var s=te(),p=n($(s),16);m(p,{title:"Revoke grant request fields",tableNumber:6,get headers(){return S},get rowCellDefinitions(){return V}});var h=n(p,6);c(h,{children:(i,b)=>{l();var t=d();t.nodeValue=`
DELETE /connect/grants/6faccb76-08a9-4b7e-ac7d-548c773d98ab HTTP/1.1
Host: idp.authserver.dk
Accept: application/json;charset=UTF-8
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
        `,r(i,t)},$$slots:{default:!0}});var u=n(h,6);c(u,{children:(i,b)=>{l();var t=d();t.nodeValue=`
HTTP/1.1 204 NoContent
Cache-Control: no-cache, no-store
        `,r(i,t)},$$slots:{default:!0}});var g=n(u,6);c(g,{children:(i,b)=>{l();var t=d();t.nodeValue=`
HTTP/1.1 404 NotFound
Cache-Control: no-cache, no-store  
        `,r(i,t)},$$slots:{default:!0}});var f=n(g,6);c(f,{children:(i,b)=>{l();var t=d();t.nodeValue=`
HTTP/1.1 403 Forbidden
Cache-Control: no-cache, no-store
        `,r(i,t)},$$slots:{default:!0}}),r(o,s)},$$slots:{default:!0}}),r(x,q),j()}export{he as component};
