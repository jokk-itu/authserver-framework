<script lang="ts">
    import CodeBlock from "../../../components/CodeBlock.svelte";
    import PageTitle from "../../../components/PageTitle.svelte";
    import Section from "../../../components/Section.svelte";
    import Table from "../../../components/Table.svelte";
    import { RowCellDefinition } from "../../../table";

    let specificationHeaders: string[] = ["Name", "Description"];
    let specificationRows: RowCellDefinition[][] = [
        [ new RowCellDefinition("OAuth2.1", "https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/"), new RowCellDefinition("Core specification for OAuth") ],
        [ new RowCellDefinition("Resource Indicators for OAuth 2.0", "https://datatracker.ietf.org/doc/rfc8707/"), new RowCellDefinition("OAuth specification for resource parameter") ] 
    ];

    let requestHeaders: string[] = ["Name", "Description"];
    let requestRows: RowCellDefinition[][] = [
        [ new RowCellDefinition("grant_type"), new RowCellDefinition("Must be equal to client_credentials. This is required.") ],
        [ new RowCellDefinition("scope"), new RowCellDefinition("Space delimited scopes. This is required.") ],
        [ new RowCellDefinition("resource"), new RowCellDefinition("URL of protected resource that is the audience of the access token. This is required.") ]
    ];

    let responseHeaders: string[] = ["Name", "Description"];
    let responseRows: RowCellDefinition[][] = [
        [ new RowCellDefinition("access_token"), new RowCellDefinition("The access token.") ],
        [ new RowCellDefinition("token_type"), new RowCellDefinition("The schema used in the Authorization HTTP header with the token, when requesting protected resources.") ],
        [ new RowCellDefinition("expires_in"), new RowCellDefinition("The amount of seconds until the token expires, from the issued time.") ],
        [ new RowCellDefinition("scope"), new RowCellDefinition("The scope the token is authorized for. It is equal to the request parameter.") ]
    ];
</script>

<svelte:head>
	<title>Client Credentials Grant</title>
</svelte:head>

<PageTitle title="Client Credentials" />
<Section title="Introduction">
    <p>The grant type "client credentials" is used at the token endpoint, in exchange for an access_token.</p>
</Section>
<Section title="Specifications">
    <Table title="Specifications" tableNumber={1} headers={specificationHeaders} rowCellDefinitions={specificationRows} />
</Section>
<Section title="Token endpoint">
    <p>If the parameter "grant_type" is passed with value "client_credentials" to the token endpoint, then an access_token is returned.</p>
    <p>Only confidential clients are eligible for this grant type, as it requires client authentication.</p>
    <p>The following is an example HTTP request using client credentials and client_secret_basic as client authentication.</p>
    <CodeBlock>
        {`
POST /connect/token HTTP/1.1
Host: idp.authserver.dk
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=client_credentials
&scope=account:update%20account:delete
&resource=https%3A%2F%2Fapi-one.protectedresource.dk
&resource=https%3A%2F%2Fapi-two.protectedresource.dk
&authorization_details=%5B%7B%22type%3A%22%3A%20%22payment%22%2C%22locations
%22%3A%20%5B%22banking.authserver.dk%22%5D%2C%22currency
%22%3A%20%22DKK%22%2C%22amount%22%3A%20%22100%2C00%22%2C%22from_account
%22%3A%20%2257b91613-d9af-48cc-83e8-c6a7ab967d15%22%2C%22to_account
%22%3A%20%2243ef445b-202c-4f73-8cab-795900bf0f84%22%7D%5D
        `}
    </CodeBlock>
    <p>The following is an example HTTP response using client credentials.</p>
    <CodeBlock>
        {`
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache, no-store

{
  "access_token": "eyJhbGciO...ssw56c",
  "token_type": "Bearer",
  "expires_in": 300,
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
        `}
    </CodeBlock>
    <p>The following table describes the request parameters. Client authentication parameters are not listed.</p>
    <Table title="Request parameters" tableNumber={2} headers={requestHeaders} rowCellDefinitions={requestRows} />
    <p>The following table describes the response parameters.</p>
    <Table title="Response parameters" tableNumber={3} headers={responseHeaders} rowCellDefinitions={responseRows} />
</Section>