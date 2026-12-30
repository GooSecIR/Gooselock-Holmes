import path from 'node:path';
import { UnsafePathError } from './errors.js';

export function normalizeEntryName(name) {
  return String(name).replaceAll('\\', '/').replace(/^\/+/, '');
}

export function safeJoin(root, entryName) {
  const normalized = normalizeEntryName(entryName);
  const parts = normalized.split('/').filter(Boolean);

  if (path.isAbsolute(normalized) || parts.includes('..')) {
    throw new UnsafePathError(`Refusing to write unsafe archive path: ${entryName}`);
  }

  const target = path.resolve(root, ...parts);
  const resolvedRoot = path.resolve(root);

  if (target !== resolvedRoot && !target.startsWith(resolvedRoot + path.sep)) {
    throw new UnsafePathError(`Refusing to write outside output directory: ${entryName}`);
  }

  return target;
}

export function jsonResponse(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body)
  });
  res.end(body);
}
