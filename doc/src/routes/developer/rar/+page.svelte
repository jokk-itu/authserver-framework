<script lang="ts">
    import PageTitle from "../../../components/PageTitle.svelte";
    import Section from "../../../components/Section.svelte";
    import Table from "../../../components/Table.svelte";
    import { RowCellDefinition } from "../../../table";

    let specificationHeaders: string[] = ["Name", "Description"];
    let specificationRows: RowCellDefinition[][] = [
        [ new RowCellDefinition('Rich Authorization Requests', 'https://datatracker.ietf.org/doc/html/rfc9396'), new RowCellDefinition('Specification for fine grained authorization') ]
    ];

    let authorizationDetailsHeaders: string[] = ["Name", "Description"];
    let authorizationDetailsFields: RowCellDefinition[][] = [
        [ new RowCellDefinition("type"), new RowCellDefinition("TODO. This is a required field.") ],
        [ new RowCellDefinition("locations"), new RowCellDefinition("TODO. This is an optional field.") ],
    ];
</script>

<svelte:head>
	<title>Rich Authorization Requests</title>
</svelte:head>

<PageTitle title="Rich Authorization Requests" />
<Section title="Introduction">
    <p>TODO</p>
</Section>
<Section title="Specifications">
    <Table title="Specifications" tableNumber={1} headers={specificationHeaders} rowCellDefinitions={specificationRows} />
</Section>
<Section title="AuthorizationDetails">
    <p>Explain authorization details</p>
    <p>Explain the fields</p>
    <p>Show an example of authorization details</p>
</Section>