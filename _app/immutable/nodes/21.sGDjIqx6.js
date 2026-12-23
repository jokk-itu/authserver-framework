import{B as e,C as t,D as n,N as r,T as i,U as a,_ as o,b as s,n as c,o as l,y as u,z as d}from"../chunks/BcnVq2ST.js";import"../chunks/BDc8gKxH.js";import{t as f}from"../chunks/KwGcAJ_j.js";import{t as p}from"../chunks/CgykUth7.js";import{n as m,t as h}from"../chunks/qkFCCDTp.js";import{n as g,t as _}from"../chunks/D7JF2y0v.js";var v=u(`<p>Access tokens are usable at resources, where their identifier is in the audience claim of the access token.
        The audience claim is deduced by the client passing resource indicators as the request parameter "resource".</p> <br/> <!>`,1),y=u(`<p>The resource parameter must be one or many URIs, which match the ClientUri of a registered Client at the AuthServer.
        The available resources are specified at the discovery endpoint, identified by the field 'protected_resources'.</p> <p>The resource can only be specified as an audience, if it is authorized for at least one of the requested scopes.</p> <br/> <p>The following HTTP example is a token request, with multiple resource parameters.</p> <p>The resource parameters are then used as the audience in the issued access token.</p> <!> <p>The following HTTP example is an incomplete authorize request, with multiple resource parameters.</p> <p>The resource parameters are then used as the authorized audience of issued access tokens, in relation to the grant of the authorize request.</p> <p>The resources are authorized once the end user has consented to the authorization request.</p> <!>`,1),b=u(`<!> <!> <!> <!>`,1);function x(u,x){e(x,!1);let S=[`Name`,`Description`],C=[[new g(`Resource Indicators`,`https://datatracker.ietf.org/doc/html/rfc8707`),new g(`Specification for specifying resources`)],[new g(`Protected Resource Metadata`,`https://datatracker.ietf.org/doc/html/rfc9728/`),new g(`Specification for protected resource metadata`)]];c();var w=b();l(`cvsin4`,e=>{r(()=>{t.title=`Resource Indicators`})});var T=i(w);m(T,{title:`Resource Indicators`});var E=n(T,2);h(E,{title:`Introduction`,children:(e,t)=>{var r=v(),c=n(i(r),4);p(c,{children:(e,t)=>{a();var n=s(`The resource indicator is required, to demand the client specifies which resources are the intended audience.
        If that is not a requirement, then all resources authorized for the requested scope, would have to be specified as the audience in the token,
        whether or not the resources are intended for usage.
        This means the resource indicators are used to enforce least privilege for tokens.`);o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}});var D=n(E,2);h(D,{title:`Specifications`,children:(e,t)=>{_(e,{title:`Specifications`,tableNumber:1,get headers(){return S},get rowCellDefinitions(){return C}})},$$slots:{default:!0}});var O=n(D,2);h(O,{title:`Indicating resources`,children:(e,t)=>{var r=y(),c=n(i(r),10);f(c,{children:(e,t)=>{a();var n=s();n.nodeValue=`
POST /connect/token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=client_credentials
&scope=account:update%20account:delete
&resource=https%3A%2F%2Fapi-one.protectedresource.dk
&resource=https%3A%2F%2Fapi-two.protectedresource.dk
`,o(e,n)},$$slots:{default:!0}});var l=n(c,8);f(l,{children:(e,t)=>{a();var n=s();n.nodeValue=`
GET /connect/authorize?resource=https%3A%2F%2Fapi-one.protectedresource.dk&resource=https%3A%2F%2Fapi-two.protectedresource.dk HTTP/1.1
Host: idp.authserver.dk
`,o(e,n)},$$slots:{default:!0}}),o(e,r)},$$slots:{default:!0}}),o(u,w),d()}export{x as component};