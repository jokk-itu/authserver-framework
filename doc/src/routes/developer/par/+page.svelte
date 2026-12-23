<script lang="ts">
    import PageTitle from "../../../components/PageTitle.svelte";
    import Section from "../../../components/Section.svelte";
    import Table from "../../../components/Table.svelte";
    import { RowCellDefinition } from "../../../table";
    import CodeBlock from "../../../components/CodeBlock.svelte";
    import { base } from "$app/paths";
    import InformationBanner from "../../../components/InformationBanner.svelte";

    let specificationHeaders: string[] = ["Name", "Description"];
    let specificationRows: RowCellDefinition[][] = [
        [ new RowCellDefinition('OAuth2.1', 'https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/'), new RowCellDefinition('Core specification for OAuth') ],
        [ new RowCellDefinition('OpenId Connect Core', 'https://openid.net/specs/openid-connect-core-1_0.html'), new RowCellDefinition('Core specification for OpenId Connect') ],
        [ new RowCellDefinition('Pushed Authorization', 'https://datatracker.ietf.org/doc/html/rfc9126'), new RowCellDefinition('Specification for pushed authorization requests') ]
    ]; 
</script>

<svelte:head>
	<title>Pushed Authorization Requests</title>
</svelte:head>

<PageTitle title="Pushed Authorization Requests" />
<Section title="Introduction">
   <p>TODO</p>
</Section>
<Section title="Specifications">
    <Table title="Specifications" tableNumber={1} headers={specificationHeaders} rowCellDefinitions={specificationRows} />
</Section>
<Section title="Endpoint">
    <p>Explain the use of the endpoint and show an example request and response</p>
</Section>