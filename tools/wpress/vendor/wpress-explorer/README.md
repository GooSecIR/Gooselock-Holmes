# WPress Explorer

A local file explorer and extractor for All-in-One WP Migration `.wpress` archives.

All-in-One WP Migration does not store backups as ordinary ZIP files. A `.wpress`
file is a custom stream-friendly archive format made of fixed-size file headers,
followed by each file's stored bytes. WPress Explorer reads that format directly,
so you can inspect a backup without installing WordPress.

## Features

- List files inside a `.wpress` archive without extracting everything.
- Read `package.json` metadata such as site URL, WordPress version, plugin version,
  database prefix, compression, and encryption flags.
- Extract a single file or the full archive.
- Run a local browser-based file explorer with upload, collapsed folder
  navigation, file downloads, and folder downloads as ZIP files.
- Supports uncompressed archives, gzip-compressed archives, and encrypted archives.
- Supports bzip2-compressed archives when the `bzip2` command is available on
  your system.
- No npm runtime dependencies.

## Screenshots

File browser:

![WPress Explorer file browser](https://i.imgur.com/NWs4OF2.png)

Code preview:

![WPress Explorer code preview](https://i.imgur.com/6Wq9RA9.png)

## Requirements

- Node.js 20 or newer.
- Optional: `bzip2` on `PATH` for bzip2-compressed backups.

## Quick Start

```bash
npm install
npm test
npm start
```

Then open:

```text
http://127.0.0.1:8787
```

## CLI Usage

```bash
node ./bin/wpress-explorer.js info backup.wpress
node ./bin/wpress-explorer.js list backup.wpress
node ./bin/wpress-explorer.js extract backup.wpress ./output
node ./bin/wpress-explorer.js extract-file backup.wpress uploads/2026/image.jpg ./output
node ./bin/wpress-explorer.js serve --port 8787
```

Encrypted archives:

```bash
node ./bin/wpress-explorer.js info backup.wpress --password "secret"
WPRESS_PASSWORD="secret" node ./bin/wpress-explorer.js extract backup.wpress ./output
```

## Archive Format Notes

Each file entry starts with a `4377` byte header:

| Offset | Length | Field |
| ---: | ---: | --- |
| 0 | 255 | file basename |
| 255 | 14 | stored content size |
| 269 | 12 | modification time |
| 281 | 4088 | path prefix |
| 4369 | 8 | CRC32 hex checksum |

After the header, the archive stores exactly `size` bytes for that entry. The
next header follows immediately. The archive ends with an EOF header block.

`package.json` and `multisite.json` are stored as plain config files. Other files
may be compressed and/or encrypted depending on `package.json`.

## Development

```bash
npm test
node ./bin/wpress-explorer.js serve --workspace .wpress-explorer
```

The local web explorer stores uploaded archives inside the workspace directory.
Downloaded files and folder ZIPs are sent directly to your browser. The
workspace directory is ignored by git.

## Project Status

This is an early developer tool. The core format reader is intentionally small
and dependency-free. Good next improvements:

- multi-select downloads,
- breadcrumbs and keyboard navigation,
- archive CRC verification,
- a packaged desktop build.

## License

GPL-3.0-or-later.
