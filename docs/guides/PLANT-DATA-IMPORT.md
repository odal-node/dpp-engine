# Import plant data through an existing gateway

Use the plant's existing gateway, event store or MES export to prepare a
product-group CSV or XLSX for the node. Keep the machine connection and
site-specific tag mapping on the plant side. The node's import boundary
accepts product records, rather than raw machine telemetry.

## Prepare the export

1. Select the product and batch records approved for the passport. Join the
   relevant machine event to the order and batch in the plant system. Retain
   the original event identifier and mapping revision there.
2. Obtain the current template and schema for the product group using the
   [integrator API](../../api/paths/integrator/). Map only fields the selected
   schema accepts. The [textile fixture](../../ops/demo/datasets/01-textile-small-valid.csv)
   illustrates a CSV with a header and a batch identifier.
3. Keep credentials and raw machine records out of the export. Record the
   export digest and the mapping revision in the plant's handoff log.

## Validate before applying

With the node origin in `NODE_URL` and an authorised bearer key in
`ODAL_API_KEY`, run a dry run from the repository root:

```bash
curl --fail-with-body \
  --header "Authorization: Bearer ${ODAL_API_KEY}" \
  --form "file=@ops/demo/datasets/01-textile-small-valid.csv" \
  --form "mode=dry_run" \
  "${NODE_URL}/integrator/api/v1/import/textile"
```

The fixture is an example. Substitute the approved export and its product
group for a plant run. Inspect the row errors and keep the returned `jobId`.
Even a dry run persists a job report. The API treats an omitted or
unrecognised `mode` as apply, so set `dry_run` explicitly when validating.
Apply only after the plant's separate approval.

Retrieve the report using the returned job identifier:

```bash
curl --fail-with-body \
  --header "Authorization: Bearer ${ODAL_API_KEY}" \
  "${NODE_URL}/integrator/api/v1/imports/${JOB_ID}"
```

For a queued import, poll the job until it completes or fails. Inspect the
row-addressed report even when the HTTP response succeeds. Record the job
identifier with the export digest and mapping revision in the plant log.
If the response is lost, reconcile the known job or passport identity before
submitting again. See the [import contract](../../api/paths/integrator/integrator_api_v1_import_%7BproductGroup%7D.yaml)
and [job status contract](../../api/paths/integrator/integrator_api_v1_imports_%7Bjob_id%7D.yaml).
