# Build dependencies

Build from the repository root with a C++20 toolchain and Xmake 2.9.8 or newer:

```sh
xmake f -m release -y
xmake build -y
```

The first configuration can compile third-party dependencies. The installed
PostPlus executables do not require Xmake, CMake, or the package cache at runtime.

## PACE configuration

`xmake.lua` uses a bundled package recipe and a pinned upstream source archive:

```lua
add_repositories("postplus-packages .")
add_requires("pace 1.3.3", {system = false, configs = {
    shared = false, http2 = true
}})
add_requireconfs("pace.openssl3", {override = true, version = "3.6.1",
    system = false, configs = {shared = false}})
```

The local recipe pins the official v1.3.3 source archive with SHA-256
`1728ec18ebe232e26c8fcb35ed6f80149dc0c88477555bcd3cdd847df6f76ef5`.
It is included so clean builds do not depend on an external recipe update.

The recipe builds runtime, net, HTTP, HTTP/1, HTTP/2, http_client, crypto, TLS and native DNS.
PACE also builds dns_encrypted when both TLS and DNS are enabled. WebSocket is disabled. The dependency graph overrides PACE's default
OpenSSL requirement with PostPlus's OpenSSL 3.6.1, keeping one static implementation
for transport, certificate management, signing, and cryptographic operations.
Do not remove that override or separately link another OpenSSL version.

Asio is used only by the independent TLS peer in `postplus-domain-tls-tests`;
production targets do not include or link it. JSON for Modern C++, SQLite, and zlib retain their existing pinned
versions. See [third-party notices](../THIRD_PARTY_NOTICES.md) for versions and
licenses; package archives include the `licenses` directory.

Inspect the resolved package graph without building PostPlus:

```sh
xmake require --info
```

## Repository troubleshooting

If Xmake cannot find a pinned dependency, the official package-recipe
cache may predate that version. Update the official repository specifically:

```sh
xmake repo --update xmake-repo
xmake f -m release -y
```

An unrelated globally configured repository can delay Xmake's initial automatic
repository update. For a machine with the required recipe repositories already
cached, configuration can temporarily skip remote recipe updates at project scope:

```sh
xmake f -m release -y --policies=network.mode:private
```

This requires the pinned recipes to be present locally. It does not provide missing
recipes, and dependency source archives still need to be available or downloadable.
Use the normal configuration command after resolving repository access, or restore
public recipe updates explicitly with `--policies=network.mode:public`. No global
proxy settings or unrelated repositories need to be removed.
