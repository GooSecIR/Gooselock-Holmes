import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { CONFIG_FILES, EOF_V1, HEADER_SIZE, READ_CHUNK_SIZE } from './constants.js';
import {
  EntryNotFoundError,
  InvalidArchiveError,
  InvalidPasswordError,
  PasswordRequiredError,
  UnsupportedCompressionError
} from './errors.js';
import { decryptPhpOpenSsl, validatePassword } from './phpCrypto.js';
import { crc32Hex } from './crc32.js';
import { normalizeEntryName, safeJoin } from './paths.js';

function trimArchiveString(buffer) {
  return buffer.toString('utf8').replace(/[\0\s]+$/g, '');
}

function parseHeader(block) {
  const name = trimArchiveString(block.subarray(0, 255));
  const size = Number.parseInt(trimArchiveString(block.subarray(255, 269)) || '0', 10);
  const mtime = Number.parseInt(trimArchiveString(block.subarray(269, 281)) || '0', 10);
  const prefix = trimArchiveString(block.subarray(281, 4369));
  const crc32 = trimArchiveString(block.subarray(4369, 4377));

  const filename = prefix && prefix !== '.' ? `${prefix}/${name}` : name;

  return {
    name: normalizeEntryName(filename),
    basename: name,
    path: prefix === '.' ? '' : normalizeEntryName(prefix),
    size,
    mtime,
    crc32
  };
}

function eofBlock(size = '', crc32 = '') {
  const block = Buffer.alloc(HEADER_SIZE);
  block.write(String(size), 255, 14, 'utf8');
  block.write(String(crc32), 4369, 8, 'utf8');
  return block;
}

function isV2Eof(block) {
  const size = trimArchiveString(block.subarray(255, 269));
  const crc = trimArchiveString(block.subarray(4369, 4377));
  return /^[0-9a-f]{8}$/i.test(crc) && block.equals(eofBlock(size, crc));
}

function isEof(block) {
  return block.equals(EOF_V1) || isV2Eof(block);
}

function bzip2Decompress(buffer) {
  const result = spawnSync('bzip2', ['-dc'], {
    input: buffer,
    maxBuffer: Math.max(buffer.length * 8, READ_CHUNK_SIZE * 2)
  });

  if (result.error) {
    throw new UnsupportedCompressionError('bzip2 archives require the bzip2 command to be available on PATH.');
  }

  if (result.status !== 0) {
    throw new UnsupportedCompressionError(result.stderr.toString('utf8').trim() || 'Could not decompress bzip2 chunk.');
  }

  return result.stdout;
}

function isProbablyText(buffer) {
  if (buffer.length === 0) {
    return true;
  }

  const sample = buffer.subarray(0, Math.min(buffer.length, 4096));
  let suspicious = 0;

  for (const byte of sample) {
    if (byte === 0) {
      return false;
    }
    if (byte < 7 || (byte > 14 && byte < 32)) {
      suspicious += 1;
    }
  }

  return suspicious / sample.length < 0.02;
}

export class WpressArchive {
  constructor(filePath, options = {}) {
    this.filePath = path.resolve(filePath);
    this.password = options.password || process.env.WPRESS_PASSWORD || null;
    this.compression = options.compression || null;
    this.packageCache = null;
    this.entriesCache = null;
  }

  list() {
    if (this.entriesCache) {
      return this.entriesCache;
    }

    const fd = fs.openSync(this.filePath, 'r');
    const archiveSize = fs.fstatSync(fd).size;
    const entries = [];
    let offset = 0;

    try {
      while (offset + HEADER_SIZE <= archiveSize) {
        const block = Buffer.alloc(HEADER_SIZE);
        const bytesRead = fs.readSync(fd, block, 0, HEADER_SIZE, offset);

        if (bytesRead !== HEADER_SIZE) {
          throw new InvalidArchiveError(`Could not read a full header at offset ${offset}.`);
        }

        if (isEof(block)) {
          break;
        }

        const entry = parseHeader(block);
        if (!entry.name) {
          throw new InvalidArchiveError(`Invalid empty entry name at offset ${offset}.`);
        }

        entry.offset = offset;
        entry.contentOffset = offset + HEADER_SIZE;
        entry.compressed = false;
        entries.push(entry);
        offset = entry.contentOffset + entry.size;
      }
    } finally {
      fs.closeSync(fd);
    }

    this.entriesCache = entries;
    return entries;
  }

  isValid() {
    const fd = fs.openSync(this.filePath, 'r');
    const archiveSize = fs.fstatSync(fd).size;

    try {
      if (archiveSize < HEADER_SIZE) {
        return false;
      }

      const block = Buffer.alloc(HEADER_SIZE);
      fs.readSync(fd, block, 0, HEADER_SIZE, archiveSize - HEADER_SIZE);
      return isEof(block);
    } finally {
      fs.closeSync(fd);
    }
  }

  archiveCrc() {
    const fd = fs.openSync(this.filePath, 'r');
    const archiveSize = fs.fstatSync(fd).size;

    try {
      if (archiveSize < HEADER_SIZE) {
        return null;
      }

      const block = Buffer.alloc(HEADER_SIZE);
      fs.readSync(fd, block, 0, HEADER_SIZE, archiveSize - HEADER_SIZE);

      if (!isV2Eof(block)) {
        return null;
      }

      return {
        size: Number.parseInt(trimArchiveString(block.subarray(255, 269)) || '0', 10),
        crc32: trimArchiveString(block.subarray(4369, 4377))
      };
    } finally {
      fs.closeSync(fd);
    }
  }

  findEntry(entryName) {
    const normalized = normalizeEntryName(entryName);
    const entry = this.list().find((item) => item.name === normalized);

    if (!entry) {
      throw new EntryNotFoundError(`Entry not found: ${entryName}`);
    }

    return entry;
  }

  package() {
    if (this.packageCache) {
      return this.packageCache;
    }

    try {
      const buffer = this.readEntryBuffer('package.json', { rawConfig: true });
      this.packageCache = JSON.parse(buffer.toString('utf8'));
    } catch {
      this.packageCache = {};
    }

    return this.packageCache;
  }

  metadata() {
    const packageJson = this.package();
    const entries = this.list();

    return {
      file: this.filePath,
      valid: this.isValid(),
      entries: entries.length,
      storedBytes: entries.reduce((sum, entry) => sum + entry.size, 0),
      archiveCrc: this.archiveCrc(),
      encrypted: Boolean(packageJson.Encrypted),
      compression: packageJson.Compression?.Enabled ? packageJson.Compression.Type : null,
      siteUrl: packageJson.SiteURL || null,
      homeUrl: packageJson.HomeURL || null,
      wordpressVersion: packageJson.WordPress?.Version || null,
      pluginVersion: packageJson.Plugin?.Version || null,
      phpVersion: packageJson.PHP?.Version || null,
      databasePrefix: packageJson.Database?.Prefix || null,
      activePlugins: packageJson.Plugins || []
    };
  }

  resolvedOptions(options = {}) {
    const packageJson = this.package();
    const password = options.password || this.password;

    if (packageJson.Encrypted) {
      if (!password) {
        throw new PasswordRequiredError('This archive is encrypted. Provide --password or WPRESS_PASSWORD.');
      }
      if (packageJson.EncryptedSignature && !validatePassword(packageJson.EncryptedSignature, password)) {
        throw new InvalidPasswordError('Invalid archive password.');
      }
    }

    return {
      password,
      compression: options.compression || this.compression || (packageJson.Compression?.Enabled ? packageJson.Compression.Type : null)
    };
  }

  readEntryBuffer(entryName, options = {}) {
    const entry = this.findEntry(entryName);
    const chunks = [];
    this.forEachDecodedChunk(entry, (chunk) => chunks.push(chunk), options);
    return Buffer.concat(chunks);
  }

  previewEntry(entryName, options = {}) {
    const entry = this.findEntry(entryName);
    const maxBytes = options.maxBytes || 1024 * 1024;

    if (entry.size > maxBytes && !CONFIG_FILES.has(entry.name)) {
      return {
        entry,
        truncated: true,
        binary: true,
        text: null,
        base64: null
      };
    }

    const buffer = this.readEntryBuffer(entry.name, options);
    const binary = !isProbablyText(buffer);

    return {
      entry,
      truncated: false,
      binary,
      text: binary ? null : buffer.toString('utf8'),
      base64: binary ? buffer.toString('base64') : null
    };
  }

  forEachDecodedChunk(entryOrName, callback, options = {}) {
    const entry = typeof entryOrName === 'string' ? this.findEntry(entryOrName) : entryOrName;
    const shouldProcess = !CONFIG_FILES.has(entry.name) && !options.rawConfig;
    const resolved = shouldProcess ? this.resolvedOptions(options) : { password: null, compression: null };
    const fd = fs.openSync(this.filePath, 'r');
    let remaining = entry.size;
    let cursor = entry.contentOffset;

    try {
      if (!shouldProcess || (!resolved.password && !resolved.compression)) {
        while (remaining > 0) {
          const length = Math.min(remaining, READ_CHUNK_SIZE);
          const buffer = Buffer.alloc(length);
          fs.readSync(fd, buffer, 0, length, cursor);
          callback(buffer);
          cursor += length;
          remaining -= length;
        }
        return;
      }

      if (resolved.compression) {
        while (remaining > 0) {
          const header = Buffer.alloc(4);
          fs.readSync(fd, header, 0, 4, cursor);
          const chunkSize = header.readUInt32BE(0);
          cursor += 4;
          remaining -= 4;

          const stored = Buffer.alloc(chunkSize);
          fs.readSync(fd, stored, 0, chunkSize, cursor);
          cursor += chunkSize;
          remaining -= chunkSize;

          let decoded = resolved.password ? decryptPhpOpenSsl(stored, resolved.password) : stored;

          if (resolved.compression === 'gzip') {
            decoded = zlib.inflateSync(decoded);
          } else if (resolved.compression === 'bzip2') {
            decoded = bzip2Decompress(decoded);
          } else {
            throw new UnsupportedCompressionError(`Unsupported compression type: ${resolved.compression}`);
          }

          callback(decoded);
        }
        return;
      }

      while (remaining > 0) {
        let length = Math.min(remaining, READ_CHUNK_SIZE);
        if (resolved.password && remaining > READ_CHUNK_SIZE) {
          length = Math.min(remaining, READ_CHUNK_SIZE + 32);
        }

        const stored = Buffer.alloc(length);
        fs.readSync(fd, stored, 0, length, cursor);
        cursor += length;
        remaining -= length;
        callback(resolved.password ? decryptPhpOpenSsl(stored, resolved.password) : stored);
      }
    } finally {
      fs.closeSync(fd);
    }
  }

  extractEntry(entryName, outputDir, options = {}) {
    const entry = this.findEntry(entryName);
    const target = safeJoin(outputDir, entry.name);
    fs.mkdirSync(path.dirname(target), { recursive: true });

    const out = fs.createWriteStream(target, { flags: options.overwrite === false ? 'wx' : 'w' });
    let crc = 0;

    return new Promise((resolve, reject) => {
      out.on('error', reject);
      out.on('finish', () => {
        fs.utimesSync(target, new Date(), new Date(entry.mtime * 1000));
        if (entry.crc32) {
          const actual = crc.toString(16).padStart(8, '0');
          if (actual.toLowerCase() !== entry.crc32.toLowerCase()) {
            reject(new InvalidArchiveError(`CRC mismatch for ${entry.name}: expected ${entry.crc32}, got ${actual}`));
            return;
          }
        }
        resolve(target);
      });

      try {
        this.forEachDecodedChunk(entry, (chunk) => {
          crc = Number.parseInt(crc32Hex(chunk, crc), 16);
          out.write(chunk);
        }, options);
        out.end();
      } catch (error) {
        out.destroy(error);
      }
    });
  }

  async extractAll(outputDir, options = {}) {
    const targets = [];

    for (const entry of this.list()) {
      targets.push(await this.extractEntry(entry.name, outputDir, options));
    }

    return targets;
  }
}
