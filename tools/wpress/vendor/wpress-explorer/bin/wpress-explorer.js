#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { WpressArchive } from '../src/WpressArchive.js';
import { startServer } from '../src/server.js';

function usage() {
  console.log(`wpress-explorer

Usage:
  wpress-explorer info <archive.wpress> [--password <password>] [--json]
  wpress-explorer list <archive.wpress> [--password <password>] [--json]
  wpress-explorer extract <archive.wpress> <output-dir> [--password <password>]
  wpress-explorer extract-file <archive.wpress> <entry-path> <output-dir> [--password <password>]
  wpress-explorer serve [--host 127.0.0.1] [--port 8787] [--workspace .wpress-explorer]

Environment:
  WPRESS_PASSWORD  Password used for encrypted archives.
`);
}

function parseArgs(argv) {
  const args = [];
  const flags = {};

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      if (['json'].includes(key)) {
        flags[key] = true;
      } else {
        flags[key] = argv[i + 1];
        i += 1;
      }
    } else {
      args.push(token);
    }
  }

  return { args, flags };
}

function humanSize(bytes) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

function printInfo(metadata) {
  console.log(`Archive: ${metadata.file}`);
  console.log(`Valid: ${metadata.valid ? 'yes' : 'no'}`);
  console.log(`Entries: ${metadata.entries}`);
  console.log(`Stored bytes: ${humanSize(metadata.storedBytes)}`);
  console.log(`Encrypted: ${metadata.encrypted ? 'yes' : 'no'}`);
  console.log(`Compression: ${metadata.compression || 'none'}`);
  console.log(`Site URL: ${metadata.siteUrl || 'unknown'}`);
  console.log(`WordPress: ${metadata.wordpressVersion || 'unknown'}`);
  console.log(`All-in-One WP Migration: ${metadata.pluginVersion || 'unknown'}`);
  if (metadata.archiveCrc) {
    console.log(`Archive CRC: ${metadata.archiveCrc.crc32} (${humanSize(metadata.archiveCrc.size)})`);
  }
}

async function main() {
  const { args, flags } = parseArgs(process.argv.slice(2));
  const command = args[0];

  if (!command || command === 'help' || command === '--help') {
    usage();
    return;
  }

  if (command === 'serve') {
    const port = Number.parseInt(flags.port || '8787', 10);
    const host = flags.host || '127.0.0.1';
    const workspace = path.resolve(flags.workspace || '.wpress-explorer');
    await startServer({ host, port, workspace });
    return;
  }

  const archivePath = args[1];
  if (!archivePath) {
    usage();
    process.exitCode = 1;
    return;
  }

  if (!fs.existsSync(archivePath)) {
    throw new Error(`Archive not found: ${archivePath}`);
  }

  const archive = new WpressArchive(archivePath, { password: flags.password });

  if (command === 'info') {
    const metadata = archive.metadata();
    if (flags.json) {
      console.log(JSON.stringify(metadata, null, 2));
    } else {
      printInfo(metadata);
    }
    return;
  }

  if (command === 'list') {
    const entries = archive.list();
    if (flags.json) {
      console.log(JSON.stringify(entries, null, 2));
    } else {
      for (const entry of entries) {
        const date = entry.mtime ? new Date(entry.mtime * 1000).toISOString() : 'unknown';
        console.log(`${entry.name}\t${humanSize(entry.size)}\t${date}\t${entry.crc32 || '-'}`);
      }
    }
    return;
  }

  if (command === 'extract') {
    const outputDir = args[2];
    if (!outputDir) {
      throw new Error('Missing output directory.');
    }
    const targets = await archive.extractAll(outputDir, { password: flags.password });
    console.log(`Extracted ${targets.length} files to ${path.resolve(outputDir)}`);
    return;
  }

  if (command === 'extract-file') {
    const entryPath = args[2];
    const outputDir = args[3];
    if (!entryPath || !outputDir) {
      throw new Error('Missing entry path or output directory.');
    }
    const target = await archive.extractEntry(entryPath, outputDir, { password: flags.password });
    console.log(`Extracted ${entryPath} to ${target}`);
    return;
  }

  usage();
  process.exitCode = 1;
}

main().catch((error) => {
  console.error(`Error: ${error.message}`);
  process.exitCode = 1;
});
