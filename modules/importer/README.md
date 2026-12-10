# Importer

## Server configuration

The `importer` service is started using `trustd`, e.g.

```shell
trustd importer --concurrency=4 --working-dir=".trustify/importer"
```

The default value for `concurrency` is 1. This is the maximum number
of importer jobs run simultaneously by the service. A value of 0 runs
one job per CPU available to the process.

The `importer` should be started with the same database and storage
options as the associated `api` service. Run the following to see what
those are:

```shell
trustd importer --help
```

## Client API

### Create a new CSAF importer

```shell
http POST localhost:8080/api/v3/importer/redhat-csaf csaf[source]=https://redhat.com/.well-known/csaf/provider-metadata.json csaf[disabled]:=false csaf[onlyPatterns][]="^cve-2023-" csaf[period]=30s csaf[v3Signatures]:=true
```

### Create a new OSV importer

```shell
http POST localhost:8080/api/v3/importer/osv-r osv[source]=https://github.com/RConsortium/r-advisory-database osv[path]=vulns osv[disabled]:=false osv[period]=30s
```

### Create a new SBOM importer

Quarkus & RHEL 9 data:

```shell
http POST localhost:8080/api/v3/importer/redhat-sbom sbom[source]=https://security.access.redhat.com/data/sbom/v1/ sbom[keys][]=https://security.access.redhat.com/data/97f5eac4.txt#77E79ABE93673533ED09EBE2DCE3823597F5EAC4 sbom[disabled]:=false sbom[onlyPatterns][]=quarkus sbom[onlyPatterns][]=rhel-9 sbom[period]=30s sbom[v3Signatures]:=true
```

### Create a new CISA KEV importer

```shell
http POST localhost:8080/api/v3/importer/kev kev[source]=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json kev[disabled]:=false kev[period]=1d
```

The optional `kev[catalog]` field sets the source identifier under which the
imported entries are stored and replaced on each run (defaults to `cisa-kev`).
Configure it when running multiple KEV importers, so they don't overwrite each
other's entries.

The entries land in the `exploit` table and are exposed by
`GET /api/v3/exploit`, `GET /api/v3/exploit/{id}` and the `exploits` field of
`GET /api/v3/vulnerability/{id}`.

### Import documents from another Trustify instance

Create one job for each document type at `POST /api/v3/importer/{name}` on the
destination. The source URL is the instance root, including any deployment
prefix. Use HTTPS for the source. OIDC issuers also require HTTPS by default. The importer
supports the current v3 API and the v2 API in Trustify 0.4.

For `source-sboms`, send the following JSON.

```json
{
  "trustify": {
    "source": "https://source.example.com/trustify",
    "type": "sbom",
    "period": "15m",
    "pageSize": 100,
    "overlap": "1h",
    "timeout": "30s",
    "oidc": {
      "issuerUrl": "https://sso.example.com/realms/trustify",
      "clientId": "trustify-import",
      "clientSecret": { "type": "env", "value": "IMPORTER_AUTH_TRUSTIFY_SECRET" }
    }
  }
}
```

For `source-advisories`, send the same configuration with `"type": "advisory"`.
The OIDC client uses the client credentials grant and needs `read.sbom` or
`read.advisory` on the source, according to the job type. For the environment
reference above, set `IMPORTER_ENV_PREFIXES=IMPORTER_AUTH_` and provide the
secret in the importer's environment. Omit `oidc` if the source permits
anonymous reads.

Set `oidc.allowHttp` to `true` to use a plain HTTP issuer on a trusted network.
This is dangerous on untrusted networks because an attacker can intercept client
credentials and tokens or tamper with discovery responses. Source requests and
their redirects still require HTTPS.

Set `pageSize` to a positive integer to control how many documents the
importer requests per page. It defaults to 100.

Set `timeout` to a positive duration such as `"45s"` to control how long
the importer waits for a source response or a stalled read and how long it
waits for OIDC discovery or token acquisition. It defaults to `"30s"`.
Source connections have a 10-second limit, reduced when `timeout` is shorter.

The first run lists all available documents. Subsequent runs list documents
ingested since the previous successful run's start, minus the overlap.
The importer compares SHA-256 digests and downloads only missing documents,
including older advisory revisions. The destination applies the job's
configured labels and processes each document through its normal ingestor.

The default overlap is one hour. The source records ingestion time before
committing, so configure an overlap that covers transaction duration, replica
lag, and clock skew. For an upgrade cutover, stop source writes, let transactions
and replicas catch up, and wait for both jobs to finish successfully. If the delay
is unknown, use `POST /api/v3/importer/{name}/force` to clear each checkpoint and
schedule a full scan. Documents already present are still skipped.

### Get all importers

```shell
http GET localhost:8080/api/v3/importer
```

### Get a specific importer

```shell
http GET localhost:8080/api/v3/importer/redhat-csaf
http GET localhost:8080/api/v3/importer/redhat-sbom
```

### Get reports

```shell
http GET localhost:8080/api/v3/importer/redhat-csaf/report
http GET localhost:8080/api/v3/importer/redhat-sbom/report
```

### Update an importer configuration

```shell
http PUT localhost:8080/api/v3/importer/redhat-csaf csaf[source]=https://redhat.com/.well-known/csaf/provider-metadata.json csaf[disabled]:=false csaf[period]=30s csaf[v3Signatures]:=true csaf[fetchRetries]:=50
```

Or, updating the existing configuration (requires `jq`). To preview the changes:

```shell
http GET localhost:8080/api/v3/importer/redhat-csaf/report | jq .configuration | jq .csaf.fetchRetries=50
```

To execute:

```shell
http GET localhost:8080/api/v3/importer/redhat-csaf | jq .configuration | jq .csaf.fetchRetries=50 | http PUT localhost:8080/api/v3/importer/redhat-csaf
```

### Patch an importer configuration

```shell
http PATCH localhost:8080/api/v3/importer/redhat-csaf "Content-Type:application/merge-patch+json" csaf[fetchRetries]:=50
```

### Delete an importer

```shell
http DELETE localhost:8080/api/v3/importer/redhat-csaf
http DELETE localhost:8080/api/v3/importer/redhat-sbom
```

### Set the enabled state of an importer

```shell
echo true | http PUT localhost:8080/api/v3/importer/redhat-sbom/enabled
```

### Force an importer run

```shell
http POST localhost:8080/api/v3/importer/redhat-sbom/force
```
