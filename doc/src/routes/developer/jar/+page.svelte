<script lang="ts">
    import CodeBlock from "../../../components/CodeBlock.svelte";
    import InformationBanner from "../../../components/InformationBanner.svelte";
    import PageTitle from "../../../components/PageTitle.svelte";
    import Section from "../../../components/Section.svelte";
    import Table from "../../../components/Table.svelte";
    import { RowCellDefinition } from "../../../table";

    let specificationHeaders: string[] = ["Name", "Description"];
    let specificationRows: RowCellDefinition[][] = [
        [ new RowCellDefinition("JWT-Secured Authorization Request", "https://datatracker.ietf.org/doc/html/rfc9101"), new RowCellDefinition("Specification to secure authorization requests using JWT") ]
    ];

    let requestObjectHeaders: string[] = ["Name", "Description"];
    let requestObjectRows: RowCellDefinition[][] = [
        [ new RowCellDefinition('typ'), new RowCellDefinition('The typ header must have value "oauth-authz-req+jwt"') ],
        [ new RowCellDefinition('aud'), new RowCellDefinition('The aud claim must have the value of the issuer field in the server metadata') ],
        [ new RowCellDefinition('iss'), new RowCellDefinition('The iss claim must have the value of the client_id') ],
        [ new RowCellDefinition('sub'), new RowCellDefinition('The sub claim must have the value of the client_id') ],
    ];
</script>

<svelte:head>
	<title>JWT-Secured Authorization Request</title>
</svelte:head>

<PageTitle title="JWT-Secured Authorization Request" />
<Section title="Introduction">
    <p>
        Authorization requests are normally exposed and susceptible to parameters being changed between the client and the identity provider. For example at the autorize endpoint.
    </p>
    <p>
        This can be remediated by passing all parameters in a JWT instead. This offers integrity guarantee, and optionally encryption.
    </p>
    <p>It is possible to pass parameters as a JWT directly, or passing a reference.</p>
</Section>
<Section title="Specifications">
    <Table title="Specifications" tableNumber={1} headers={specificationHeaders} rowCellDefinitions={specificationRows} />
</Section>
<Section title="Request Object">
    <p>The JWT is also named a "Request object" and contains all of the parameters, which would normally have been passed.</p>
    <p>The request must also contain the client_id parameter, and must match the "Request Object" client_id.</p>
    <br>
    <p>The following table describes values of important fields in the "Request Object"</p>
    <Table title="Request Object fields" tableNumber={2} headers={requestObjectHeaders} rowCellDefinitions={requestObjectRows} />
    <br>
    <p>The following example shows a signed request object where authorization claims are omitted.</p>
    <CodeBlock>
        {`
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
        `}
    </CodeBlock>
</Section>
<Section title="Authorization">
    <p>The "Request Object" can be passed as a value using the "request" parameter or as a reference using the "request_uri" parameter.</p>
    <p>The value of "request" must be a valid JWT.</p>
    <br>
    <p>If the request_uri references a "Request Object" at the client, then the request_uri must be a URI.</p>
    <p>If the request_uri was provided to the client by the identity provider, then it must be a URN. As is the case for the pushed authorization flow.</p>
    <br>
    <p>It can be useful for clients to pass a reference at the authorize endpoint, if networks are slow.</p>
    <p>Other flows do not allow references, such as pushed authorization, where request size should not be an issue.</p>
    <br>
    <p>The following example shows an HTTP request at the authorize endpoint, passing a "Request Object" as a value.</p>
    <CodeBlock>
        {`
GET /connect/authorize?client_id=s6BhdRkqt3&request=eyJhbGci... HTTP/1.1
Host: idp.authserver.dk
        `}
    </CodeBlock>
    <br>
    <p>The following example shows an HTTP request at the authorize endpoint, passing a reference to a "Request Object"</p>
    <CodeBlock>
        {`
GET /connect/authorize?client_id=s6BhdRkqt3&request_uri=https%3A%2F%2Fwebapp.authserver.dk%2Frequest.jwt%239310d2f9-b1f8-4e20-a358-bf3a5e4fe480
Host: idp.authserver.dk
        `}
    </CodeBlock>
    <br>
    <p>The request_uri endpoint must be HTTPS and use the GET method. It must have the content-type "application/oauth-authz-req+jwt" and its content must be a valid "Request Object".</p>
    <p>It must also be registered at the client, but without query or fragment parameters. This enables the request_uri to be dynamic and shortlived using query or fragment parameters.</p>
    <InformationBanner>
        <p>
            It is recommended by the Identity Provider to secure itself against DoS attacks through timeouts and response size limitations when requesting the request_uri endpoint.
            There is a default timeout and response size limit in AuthServer, which is customizable.
        </p>
    </InformationBanner>
    <br>
    <p>The following example shows an HTTP request at the request_uri endpoint.</p>
    <CodeBlock>
        {`
GET /request.jwt%239310d2f9-b1f8-4e20-a358-bf3a5e4fe480
Host: webapp.authserver.dk
Accept: application/oauth-authz-req+jwt
        `}
    </CodeBlock>
    <br>
    <p>The following example shows an HTTP response at the request_uri endpoint.</p>
    <CodeBlock>
        {`
HTTP/1.1 200 OK
Content-Type: application/oauth-authz-req+jwt

eyJhbGciOiJSUzI1NiIsImtpZCI6Ims...
        `}
    </CodeBlock>
</Section>