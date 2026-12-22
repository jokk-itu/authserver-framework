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
        [ new RowCellDefinition('OpenId Connect Core', 'https://openid.net/specs/openid-connect-core-1_0.html'), new RowCellDefinition('Core specification for OpenId Connect') ]
    ]; 
</script>

<svelte:head>
	<title>Authorize</title>
</svelte:head>

<PageTitle title="Authorize" />
<Section title="Introduction">
   <p>TODO</p>
</Section>
<Section title="Specifications">
    <Table title="Specifications" tableNumber={1} headers={specificationHeaders} rowCellDefinitions={specificationRows} />
</Section>
<Section title="Reponsetype code">
    <p>Explain the use of code, and provide request and response examples</p>
</Section>
<Section title="Reponsetype none">
    <p>Explain the use of none, and provide request and response examples</p>
</Section>
<Section title="Interaction">
    <p>Explain the different kinds of interactions and how to use prompt</p>
</Section>