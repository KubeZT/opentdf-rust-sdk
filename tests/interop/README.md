# Interoperability

The [Java driver](java/README.md) and [Go driver](go/README.md) use pinned
upstream SDKs. Start the platform and provision test identities with the
[local KAS setup](java/local-kas.md).

Set the Java driver's environment variables, activate a virtual environment
with the Python SDK installed, and supply these three Keycloak access tokens.
Each token must be issued for the local Platform.

| Variable | Client |
| --- | --- |
| `OTDF_ACCESS_TOKEN` | `opentdf-sdk` |
| `OTDF_SHARED_ACCESS_TOKEN` | `opentdf-shared-reader` |
| `OTDF_DENIED_ACCESS_TOKEN` | `opentdf-denied` |

```sh
sh tests/interop/matrix.sh /path/to/opentdf-python-sdk
```

The matrix compares a two-segment payload across both ZIP profiles and the
peers that read them. It also checks shared KAS access and verifies failed
reads leave the destination absent. See [two-site acceptance cases](federation.md)
for the federation tests.
