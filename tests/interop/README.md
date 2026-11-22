# Interoperability

Use the [Java driver](java/README.md) to check a TDF against OpenTDF Java
SDK 0.19.1. It can create a TDF, open it, and check that KAS denies a read.
The [local KAS setup](java/local-kas.md) provisions both test identities.

To test all writer and reader combinations, install the Python SDK in your
active virtual environment and set `OTDF_ACCESS_TOKEN` to an entitled
access token from the same Keycloak client. Use the Java driver settings
for the rest of the environment.

```sh
sh tests/interop/matrix.sh /path/to/opentdf-python-sdk
```

The matrix checks the recovered bytes of a payload that spans two segments.
