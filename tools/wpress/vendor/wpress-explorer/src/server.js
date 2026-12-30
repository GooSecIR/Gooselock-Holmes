import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WpressArchive } from './WpressArchive.js';
import { crc32 } from './crc32.js';
import { jsonResponse } from './paths.js';
import { writeZipStream } from './zipWriter.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const PUBLIC_DIR = path.join(ROOT, 'public');

function contentType(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  return {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml'
  }[ext] || 'application/octet-stream';
}

function sanitizeName(name) {
  return path.basename(String(name || 'archive.wpress')).replace(/[^a-z0-9._-]+/gi, '-');
}

function attachmentName(name) {
  return sanitizeName(name || 'download').replace(/"/g, '');
}

function contentDisposition(name) {
  const safe = attachmentName(name);
  return `attachment; filename="${safe}"; filename*=UTF-8''${encodeURIComponent(safe)}`;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch (error) {
        reject(error);
      }
    });
    req.on('error', reject);
  });
}

function registryPath(workspace) {
  return path.join(workspace, 'archives.json');
}

function loadRegistry(workspace) {
  try {
    return JSON.parse(fs.readFileSync(registryPath(workspace), 'utf8'));
  } catch {
    return {};
  }
}

function saveRegistry(workspace, registry) {
  fs.writeFileSync(registryPath(workspace), JSON.stringify(registry, null, 2));
}

function treeFromEntries(entries) {
  const root = { name: '', path: '', type: 'directory', children: new Map(), files: 0, size: 0 };

  for (const entry of entries) {
    const parts = entry.name.split('/').filter(Boolean);
    let cursor = root;
    cursor.files += 1;
    cursor.size += entry.size;

    parts.forEach((part, index) => {
      const currentPath = parts.slice(0, index + 1).join('/');
      const isFile = index === parts.length - 1;

      if (!cursor.children.has(part)) {
        cursor.children.set(part, isFile
          ? { name: part, path: currentPath, type: 'file', size: entry.size, mtime: entry.mtime, crc32: entry.crc32 }
          : { name: part, path: currentPath, type: 'directory', children: new Map(), files: 0, size: 0 });
      }

      cursor = cursor.children.get(part);
      if (!isFile) {
        cursor.files += 1;
        cursor.size += entry.size;
      }
    });
  }

  function serialize(node) {
    if (node.type === 'file') {
      return node;
    }

    return {
      name: node.name,
      path: node.path,
      type: node.type,
      files: node.files,
      size: node.size,
      children: [...node.children.values()]
        .map(serialize)
        .sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'directory' ? -1 : 1))
    };
  }

  return serialize(root);
}

function findArchive(workspace, id) {
  const registry = loadRegistry(workspace);
  const record = registry[id];
  if (!record || !fs.existsSync(record.path)) {
    return null;
  }
  return record;
}

function entriesForPath(archive, selectedPath) {
  const cleanPath = String(selectedPath || '').replaceAll('\\', '/').replace(/^\/+|\/+$/g, '');
  const entries = archive.list();
  const file = cleanPath ? entries.find((entry) => entry.name === cleanPath) : null;

  if (file) {
    return { type: 'file', entries: [file], path: cleanPath };
  }

  const prefix = cleanPath ? `${cleanPath}/` : '';
  const matched = entries.filter((entry) => !prefix || entry.name.startsWith(prefix));

  return { type: 'directory', entries: matched, path: cleanPath };
}

function zipNameFor(record, selectedPath) {
  if (selectedPath) {
    return `${path.posix.basename(selectedPath)}.zip`;
  }

  return `${path.parse(record.name).name || 'archive'}.zip`;
}

function zipEntryName(entryName, selectedPath) {
  if (!selectedPath) {
    return entryName;
  }

  const prefix = `${selectedPath.replace(/\/+$/g, '')}/`;
  return path.posix.join(path.posix.basename(selectedPath), entryName.slice(prefix.length));
}

async function handleApi(req, res, workspace) {
  const url = new URL(req.url, 'http://localhost');
  const registry = loadRegistry(workspace);

  if (req.method === 'GET' && url.pathname === '/api/archives') {
    jsonResponse(res, 200, Object.values(registry));
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/upload') {
    const uploadsDir = path.join(workspace, 'uploads');
    fs.mkdirSync(uploadsDir, { recursive: true });

    const name = sanitizeName(url.searchParams.get('name') || req.headers['x-file-name']);
    const id = crypto.randomUUID();
    const target = path.join(uploadsDir, `${id}-${name}`);
    const out = fs.createWriteStream(target);

    req.pipe(out);
    await new Promise((resolve, reject) => {
      out.on('finish', resolve);
      out.on('error', reject);
      req.on('error', reject);
    });

    const archive = new WpressArchive(target);
    const metadata = archive.metadata();
    const record = { id, name, path: target, uploadedAt: new Date().toISOString(), metadata };
    registry[id] = record;
    saveRegistry(workspace, registry);
    jsonResponse(res, 200, record);
    return;
  }

  if (req.method === 'GET' && url.pathname === '/api/archive') {
    const record = findArchive(workspace, url.searchParams.get('id'));
    if (!record) {
      jsonResponse(res, 404, { error: 'Archive not found.' });
      return;
    }

    const archive = new WpressArchive(record.path);
    const entries = archive.list();
    jsonResponse(res, 200, {
      ...record,
      metadata: archive.metadata(),
      entries,
      tree: treeFromEntries(entries)
    });
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/preview') {
    const body = await readJson(req);
    const record = findArchive(workspace, body.id);
    if (!record) {
      jsonResponse(res, 404, { error: 'Archive not found.' });
      return;
    }

    const archive = new WpressArchive(record.path, { password: body.password });
    const preview = archive.previewEntry(body.path, { password: body.password });
    jsonResponse(res, 200, preview);
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/extract') {
    const body = await readJson(req);
    const record = findArchive(workspace, body.id);
    if (!record) {
      jsonResponse(res, 404, { error: 'Archive not found.' });
      return;
    }

    const outputDir = path.join(workspace, 'extracted', path.parse(record.name).name);
    const archive = new WpressArchive(record.path, { password: body.password });
    const targets = body.path
      ? [await archive.extractEntry(body.path, outputDir, { password: body.password })]
      : await archive.extractAll(outputDir, { password: body.password });

    jsonResponse(res, 200, { outputDir, count: targets.length, targets });
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/download') {
    const body = await readJson(req);
    const record = findArchive(workspace, body.id);
    if (!record) {
      jsonResponse(res, 404, { error: 'Archive not found.' });
      return;
    }

    const archive = new WpressArchive(record.path, { password: body.password });
    archive.resolvedOptions({ password: body.password });

    const selection = entriesForPath(archive, body.path);
    if (selection.entries.length === 0) {
      jsonResponse(res, 404, { error: 'Selected file or folder was not found.' });
      return;
    }

    if (selection.type === 'file') {
      const entry = selection.entries[0];
      res.writeHead(200, {
        'content-type': 'application/octet-stream',
        'content-disposition': contentDisposition(path.posix.basename(entry.name))
      });
      archive.forEachDecodedChunk(entry, (chunk) => {
        res.write(chunk);
      }, { password: body.password });
      res.end();
      return;
    }

    res.writeHead(200, {
      'content-type': 'application/zip',
      'content-disposition': contentDisposition(zipNameFor(record, selection.path))
    });

    await writeZipStream(res, selection.entries.map((entry) => ({
      name: zipEntryName(entry.name, selection.path),
      mtime: entry.mtime,
      writeContent: (onChunk) => {
        let currentCrc = 0;
        archive.forEachDecodedChunk(entry, (chunk) => {
          currentCrc = crc32(chunk, currentCrc);
          onChunk(chunk, currentCrc);
        }, { password: body.password });
      }
    })));
    res.end();
    return;
  }

  jsonResponse(res, 404, { error: 'Unknown API endpoint.' });
}

function serveStatic(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const requested = url.pathname === '/' ? '/index.html' : url.pathname;
  const target = path.resolve(PUBLIC_DIR, `.${requested}`);

  if (!target.startsWith(PUBLIC_DIR) || !fs.existsSync(target) || !fs.statSync(target).isFile()) {
    res.writeHead(404);
    res.end('Not found');
    return;
  }

  res.writeHead(200, { 'content-type': contentType(target) });
  fs.createReadStream(target).pipe(res);
}

export async function startServer({ host = '127.0.0.1', port = 8787, workspace = '.wpress-explorer' } = {}) {
  const resolvedWorkspace = path.resolve(workspace);
  fs.mkdirSync(resolvedWorkspace, { recursive: true });

  const server = http.createServer((req, res) => {
    if (req.url.startsWith('/api/')) {
      handleApi(req, res, resolvedWorkspace).catch((error) => {
        jsonResponse(res, 500, { error: error.message });
      });
      return;
    }

    serveStatic(req, res);
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  console.log(`WPress Explorer is running at http://${host}:${port}`);
  console.log(`Workspace: ${resolvedWorkspace}`);
}
