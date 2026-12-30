# `.wpress` Format

This document describes the part of the All-in-One WP Migration archive format
used by WPress Explorer.

## Entry Layout

Each archive entry is:

```text
4377 byte header
N bytes of stored content
```

The stored content size is read from the header. Readers can index an archive by
reading a header, seeking over the stored content, and repeating until the EOF
block is reached.

## Header Layout

```text
name    255 bytes
size     14 bytes
mtime    12 bytes
path   4088 bytes
crc32     8 bytes
```

The archive stores text fields as null-padded byte strings. `name` is the file
basename. `path` is the directory prefix. If `path` is `.`, the file is at the
archive root.

## Config Files

`package.json` and `multisite.json` are not compressed or encrypted. This allows
readers to inspect metadata before extracting the archive.

## Compression

When `package.json` contains:

```json
{
  "Compression": {
    "Enabled": true,
    "Type": "gzip"
  }
}
```

each original 512000-byte chunk is compressed independently. The archive stores
a 4-byte big-endian compressed chunk length before every compressed chunk.

The supported compression types are:

- `gzip`: handled with Node.js zlib inflate.
- `bzip2`: handled through the system `bzip2 -dc` command.

## Encryption

Encrypted archives use AES-256-CBC. The encrypted payload is stored as:

```text
16 byte IV
ciphertext
```

The OpenSSL key is derived from `sha1(password, binary)`, truncated to the IV
length by the plugin, then interpreted by OpenSSL for AES-256-CBC. WPress
Explorer mirrors this behavior by zero-padding that 16-byte key material to the
32 bytes required by Node.js crypto.
