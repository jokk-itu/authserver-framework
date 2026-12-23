import{B as e,C as t,D as n,N as r,T as i,U as a,_ as o,b as s,n as c,o as l,y as u,z as d}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as f}from"../chunks/KwGcAJ_j.js";import{t as p}from"../chunks/CgykUth7.js";import{n as m,t as h}from"../chunks/qkFCCDTp.js";import{n as g,t as _}from"../chunks/D7JF2y0v.js";var v=u(`<p>A grant is proof of an end-user authenticating and consenting to a client to act on behalf of them.
        The grant can be single use, and when the end-user authenticates again, a new grant is created.</p> <p>Grants can also be re-used, by updating the grant through merging or replacing privileges of the grant.
        It is also possible to have concurrent grants.</p> <p>The grant can be queried and all the associated details are returned, and it is also possible to revoke a grant.</p> <br/> <p>There are use cases such as incremental authorization, where privileges are added to the grant over time as needed.
        Or fine grained grants, where each grant has a small subset of privileges instead of having one large grant.</p>`,1),y=u(`<p>During authorization it is possible to request a new grant to be created, or reusing an existing grant by replacing or merging privileges.
        The parameters are described in table 2.</p> <br/> <!> <br/> <!>`,1),b=u(`<p>After authorization and the grant has been created, it is possible to query the grant from an endpoint.
        It can be useful to query the grant to show its content to the end-user
        or programmatically increase or decrease privileges on subsequent authorization requests.
        It can also be used by resources to implement fine-grained authorization.</p> <br/> <p>The endpoint accepts HTTP GET and an id of the grant, which is retrieved when requesting the token endpoint.
        And an access token that requires the scope "grant_management_query" and the token must belong to the grant being queried.</p> <p>Only confidential clients are allowed to request the endpoint, as it requires client authentication.</p> <br/> <p>The request parameters are described in table 3.</p> <br/> <!> <br/> <p>The response parameters are described in table 4 and 5.</p> <br/> <!> <br/> <!> <br/> <p>The following HTTP example shows a request to the endpoint.</p> <!> <br/> <p>The following HTTP example shows an OK response from the endpoint.</p> <!> <br/> <p>The following HTTP example shows a NotFound response from the endpoint.</p> <!> <br/> <p>The following HTTP example shows a Forbidden response from the endpoint.</p> <!>`,1),x=u(`<p>After authorization and the grant has been created, it is possible to revoke the grant from an endpoint.
        It can be useful to revoke the grant when it is no longer of use. It revokes all data associated with the grant.</p> <br/> <p>The endpoint accepts HTTP DELETE and an id of the grant, which is retrieved when requesting the token endpoint.
        And an access token that requires the scope "grant_management_revoke" and the token must belong to the grant being revoked.</p> <p>Only confidential clients are allowed to request the endpoint, as it requires client authentication.</p> <p>The response is HTTP status code 204 no content.</p> <br/> <p>The request parameters are described in table 6.</p> <br/> <!> <br/> <p>The following HTTP example shows a request to the endpoint.</p> <!> <br/> <p>The following HTTP example shows an OK response from the endpoint.</p> <!> <br/> <p>The following HTTP example shows a NotFound response from the endpoint.</p> <!> <br/> <p>The following HTTP example shows a Forbidden response from the endpoint.</p> <!>`,1),S=u(`<!> <!> <!> <!> <!> <!>`,1);function C(u,C){e(C,!1);let w=[`Name`,`Description`],T=[[new g(`Grant Management`,`https://openid.net/specs/oauth-v2-grant-management.html`),new g(`Grant Management specification`)]],E=[`Name`,`Description`],D=[[new g(`grant_id`),new g(`Unique identifier of the grant. This is required if a grant is updated.`)],[new g(`grant_management_action`),new g(`Action to perform for the grant. Either create, merge or replace. This is optional.`)]],O=[`Name`,`Description`],k=[[new g(`grant_id`),new g(`Unique identifier of the grant passed as a path parameter. This is required.`)]],A=[`Name`,`Description`],j=[[new g(`scopes`),new g(`Array of scope objects. This is required.`)],[new g(`claims`),new g(`Array of claim types. This is required.`)],[new g(`authorization_details`),new g(`Array of authorization detail type objects. This is optional.`)],[new g(`created_at`),new g(`Unix time in seconds of authorization grant creation. This is required.`)],[new g(`updated_at`),new g(`Unix time in seconds of authorization grant latest update. This is required.`)]],M=[`Name`,`Description`],N=[[new g(`scopes`),new g(`Array of scopes that are allowed to be combined with the resource URI. This is required.`)],[new g(`resources`),new g(`Array of resource URIs that are allowed audiences of tokens associated with the grant. It only contains one URI. This is required.`)]],P=[`Name`,`Description`],F=[[new g(`grant_id`),new g(`Unique identifier of the grant passed as a path parameter. This is required.`)]];c();var I=S();l(`1i5z1ly`,e=>{r(()=>{t.title=`Grant Management`})});var L=i(I);m(L,{title:`Grant Management`});var R=n(L,2);h(R,{title:`Introduction`,children:(e,t)=>{var n=v();a(8),o(e,n)},$$slots:{default:!0}});var z=n(R,2);h(z,{title:`Specifications`,children:(e,t)=>{_(e,{title:`Specifications`,tableNumber:1,get headers(){return w},get rowCellDefinitions(){return T}})},$$slots:{default:!0}});var B=n(z,2);h(B,{title:`Authorization grant`,children:(e,t)=>{var r=y(),c=n(i(r),4);_(c,{title:`Authorization grant request fields`,tableNumber:2,get headers(){return E},get rowCellDefinitions(){return D}});var l=n(c,4);p(l,{children:(e,t)=>{a();var n=s(`If the grant_management_action is not provided, then the default behaviour is creating a grant.`);o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}});var V=n(B,2);h(V,{title:`Query grant`,children:(e,t)=>{var r=b(),c=n(i(r),14);_(c,{title:`Query grant request fields`,tableNumber:3,get headers(){return O},get rowCellDefinitions(){return k}});var l=n(c,8);_(l,{title:`Query grant response fields`,tableNumber:4,get headers(){return A},get rowCellDefinitions(){return j}});var u=n(l,4);_(u,{title:`Query grant scope response fields`,tableNumber:5,get headers(){return M},get rowCellDefinitions(){return N}});var d=n(u,6);f(d,{children:(e,t)=>{a();var n=s();n.nodeValue=`
GET /connect/grants/6faccb76-08a9-4b7e-ac7d-548c773d98ab HTTP/1.1
Host: idp.authserver.dk
Accept: application/json;charset=UTF-8
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
        `,o(e,n)},$$slots:{default:!0}});var p=n(d,6);f(p,{children:(e,t)=>{a();var n=s();n.nodeValue=`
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
        `,o(e,n)},$$slots:{default:!0}});var m=n(p,6);f(m,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 404 NotFound
Cache-Control: no-cache, no-store  
        `,o(e,n)},$$slots:{default:!0}});var h=n(m,6);f(h,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 403 Forbidden
Cache-Control: no-cache, no-store
        `,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}});var H=n(V,2);h(H,{title:`Revoke grant`,children:(e,t)=>{var r=x(),c=n(i(r),16);_(c,{title:`Revoke grant request fields`,tableNumber:6,get headers(){return P},get rowCellDefinitions(){return F}});var l=n(c,6);f(l,{children:(e,t)=>{a();var n=s();n.nodeValue=`
DELETE /connect/grants/6faccb76-08a9-4b7e-ac7d-548c773d98ab HTTP/1.1
Host: idp.authserver.dk
Accept: application/json;charset=UTF-8
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
        `,o(e,n)},$$slots:{default:!0}});var u=n(l,6);f(u,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 204 NoContent
Cache-Control: no-cache, no-store
        `,o(e,n)},$$slots:{default:!0}});var d=n(u,6);f(d,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 404 NotFound
Cache-Control: no-cache, no-store  
        `,o(e,n)},$$slots:{default:!0}});var p=n(d,6);f(p,{children:(e,t)=>{a();var n=s();n.nodeValue=`
HTTP/1.1 403 Forbidden
Cache-Control: no-cache, no-store
        `,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}}),o(u,I),d()}export{C as component};