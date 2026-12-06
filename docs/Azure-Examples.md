# Azure Blob Storage example

`examples/azure/blob` uses the official Azure Go Blob SDK to create a
container, upload a blob, and download it from **Azurite**. It accepts only an
HTTP endpoint on loopback or the Compose hostname `azurite`, with the
well-known Azurite development account and key. The transport rejects
redirects to any other host. No Azure account or real credential is used.

```sh
make azure-test
make azure-down
```

The example binds Azurite to `127.0.0.1:10000`. For an already running local
emulator:

```sh
AZURITE_BLOB_URL=http://127.0.0.1:10000/devstoreaccount1 \
  go run ./examples/azure/blob
```

Azurite may lag the SDK's API version. This fixture starts it with
`--skipApiVersionCheck` for local compatibility; that option is confined to
the emulator. The output says `HTTP emulator; no TLS or PQ key exchange`.
Shared Key authentication in this fixture does not encrypt transport data.

For an Azure deployment, supply normal credentials and HTTPS through your
application's own configuration. This example intentionally has no real
account path. Measure the negotiated group on each relevant TLS edge before
claiming PQ key exchange; neither an SDK call nor Azure hosting proves it.

See [Microsoft's Azurite connection string documentation](https://learn.microsoft.com/en-us/azure/storage/storage-configure-connection-string)
for the published development account and [Azure's Go Blob SDK guide](https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-go-get-started)
for production client setup.
