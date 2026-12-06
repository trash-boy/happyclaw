/** Shared, synchronous file codec and security boundary for vault links. */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { isUtf8 } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import { DATA_DIR } from './data-directory.js';
import { resolveCredentialSyncRoots } from './credential-sync-settings.js';

export class CredentialSourceError extends Error {
  constructor(public code: string) {
    super(code);
  }
}
export type SourceFormat = 'dotenv' | 'json';
export interface SourceMapping {
  key: string;
  type: string;
  rootArray?: boolean;
}
export interface SourceValue {
  key: string;
  value: string;
  mapping: SourceMapping;
}
const fail = (code: string): never => {
  throw new CredentialSourceError(code);
};
const inside = (file: string, root: string) => {
  const relative = path.relative(root, file);
  return (
    relative === '' ||
    (!relative.startsWith('..' + path.sep) &&
      relative !== '..' &&
      !path.isAbsolute(relative))
  );
};
const installDir = fileURLToPath(new URL('../', import.meta.url));
function canonical(file: string): string {
  // Resolve existing ancestors as well, including a not-yet-created config directory.
  if (fs.existsSync(file)) return fs.realpathSync(file);
  const parent = path.dirname(file);
  return parent === file
    ? file
    : path.join(canonical(parent), path.basename(file));
}
export function validateCredentialSourcePath(
  file: string,
  roots: string | string[] = resolveCredentialSyncRoots(),
  dataDir = DATA_DIR,
  executable = false,
): string {
  if (!roots || roots.length === 0) return fail('SOURCE_DISABLED');
  if (!path.isAbsolute(file)) return fail('SOURCE_PATH_ABSOLUTE');
  try {
    const resolved = fs.realpathSync(file);
    const allowed = validateCredentialSyncRoots(
      Array.isArray(roots) ? roots : roots.split(':').filter(Boolean),
      dataDir,
    );
    if (!allowed.some((root) => inside(resolved, root)))
      return fail('SOURCE_OUTSIDE_ROOTS');
    if (
      [installDir, path.join(dataDir, 'config')].some((root) =>
        inside(resolved, canonical(root)),
      )
    )
      return fail('SOURCE_FORBIDDEN_PATH');
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) return fail('SOURCE_NOT_FILE');
    if (!executable && stat.size > 256 * 1024) return fail('SOURCE_TOO_LARGE');
    if (stat.uid !== process.getuid?.()) return fail('SOURCE_OWNER');
    if (stat.mode & 0o022) return fail('SOURCE_PERMISSIONS');
    if (executable) fs.accessSync(resolved, fs.constants.X_OK);
    return resolved;
  } catch (error) {
    if (error instanceof CredentialSourceError) throw error;
    return fail('SOURCE_UNREADABLE');
  }
}
export const credentialFileHash = (content: string) =>
  crypto.createHash('sha256').update(content).digest('hex');
// Match whole assignments, including quoted multiline values; retain exact spans.
function assignments(content: string) {
  return [
    ...content.matchAll(
      /^[ \t\uFEFF]*(?:export[ \t]+)?([\w.-]+)[ \t]*(?:=|:[ \t]+)[ \t]*(?:"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`|[^\r\n]*)(?:[^\r\n]*)/gm,
    ),
  ];
}
function dotenvValue(raw: string): string {
  const value = raw.trim();
  if (/^['"`]/.test(value)) {
    const quote = value[0];
    let end = 1;
    for (; end < value.length; end++) {
      if (value[end] === '\\') {
        end++;
        continue;
      }
      if (value[end] === quote) break;
    }
    if (end === value.length) return fail('SOURCE_PARSE_ERROR');
    const body = value.slice(1, end);
    return quote === '"'
      ? body.replace(
          /\\([nrt"\\])/g,
          (_, ch: string) => ({ n: '\n', r: '\r', t: '\t' })[ch] ?? ch,
        )
      : body;
  }
  return value.replace(/#.*$/, '').trim();
}
export function parseSourceFile(
  content: string,
  format: SourceFormat,
): SourceValue[] {
  try {
    let result: SourceValue[];
    if (format === 'dotenv') {
      const map = new Map<string, SourceValue>();
      const matches = assignments(content);
      for (const match of matches) {
        const raw = match[0].replace(
          /^[ \t\uFEFF]*(?:export[ \t]+)?[\w.-]+[ \t]*(?:=|:[ \t]+)[ \t]*/,
          '',
        );
        map.set(match[1], {
          key: match[1],
          value: dotenvValue(raw),
          mapping: { key: match[1], type: 'string' },
        });
      }
      // Reject malformed non-comment lines instead of silently removing their keys.
      let cursor = 0;
      const gaps: string[] = [];
      for (const match of matches) {
        gaps.push(content.slice(cursor, match.index));
        cursor = match.index! + match[0].length;
      }
      const residue = gaps.join('') + content.slice(cursor);
      if (
        residue
          .split(/\r?\n/)
          .some((line) => line.trim() && !line.trimStart().startsWith('#'))
      )
        return fail('SOURCE_PARSE_ERROR');
      result = [...map.values()];
    } else {
      const object: unknown = JSON.parse(content.replace(/^\uFEFF/, ''));
      if (!object || typeof object !== 'object')
        return fail('SOURCE_PARSE_ERROR');
      result = Array.isArray(object)
        ? [
            {
              key: 'cookie',
              value: JSON.stringify(object),
              mapping: { key: 'cookie', type: 'array', rootArray: true },
            },
          ]
        : Object.entries(object).map(([key, value]) => ({
            key: key === 'cookies' && Array.isArray(value) ? 'cookie' : key,
            value:
              typeof value === 'object' ? JSON.stringify(value) : String(value),
            mapping: {
              key,
              type:
                value === null
                  ? 'null'
                  : Array.isArray(value)
                    ? 'array'
                    : typeof value,
            },
          }));
    }
    if (
      new Set(result.map((e) => e.key)).size !== result.length ||
      result.length > 200 ||
      result.some(
        (e) =>
          !e.key.trim() ||
          e.key !== e.key.trim() ||
          e.key.length > 128 ||
          /[\x00-\x1f\x7f]/.test(e.key) ||
          e.value.length > 32768 ||
          (e.mapping.type === 'number' && !Number.isFinite(Number(e.value))),
      )
    )
      return fail('SOURCE_INVALID_ENTRIES');
    return result;
  } catch (error) {
    if (error instanceof CredentialSourceError) throw error;
    return fail('SOURCE_PARSE_ERROR');
  }
}
export interface SourceEdit {
  mapping: SourceMapping;
  value?: string;
}
function jsonStringEnd(content: string, start: number): number {
  for (let index = start + 1; index < content.length; index++) {
    if (content[index] === '\\') index++;
    else if (content[index] === '"') return index + 1;
  }
  return fail('SOURCE_PARSE_ERROR');
}
function jsonValueEnd(content: string, start: number): number {
  if (content[start] === '"') return jsonStringEnd(content, start);
  if (content[start] === '{' || content[start] === '[') {
    let depth = 0;
    for (let index = start; index < content.length; index++) {
      if (content[index] === '"') index = jsonStringEnd(content, index) - 1;
      else if (content[index] === '{' || content[index] === '[') depth++;
      else if (
        (content[index] === '}' || content[index] === ']') &&
        --depth === 0
      )
        return index + 1;
    }
    return fail('SOURCE_PARSE_ERROR');
  }
  const length = content.slice(start).search(/[,}\]\s]/);
  return length < 0 ? content.length : start + length;
}
function jsonFields(content: string) {
  const fields: Array<{
    key: string;
    start: number;
    valueStart: number;
    end: number;
    leading: string;
  }> = [];
  let cursor = content.indexOf('{') + 1;
  while (cursor < content.length) {
    const gap = cursor;
    while (/\s/.test(content[cursor] ?? '')) cursor++;
    if (content[cursor] === '}') break;
    const start = cursor;
    const keyEnd = jsonStringEnd(content, start);
    const key: string = JSON.parse(content.slice(start, keyEnd));
    cursor = keyEnd;
    while (/\s/.test(content[cursor] ?? '')) cursor++;
    cursor++; // colon; parseSourceFile validated the complete document first
    while (/\s/.test(content[cursor] ?? '')) cursor++;
    const valueStart = cursor;
    const end = jsonValueEnd(content, valueStart);
    fields.push({
      key,
      start,
      valueStart,
      end,
      leading: content.slice(gap, start),
    });
    cursor = end;
    while (/\s/.test(content[cursor] ?? '')) cursor++;
    if (content[cursor] !== ',') break;
    cursor++;
  }
  return fields;
}
export function rewriteSourceFile(
  content: string,
  format: SourceFormat,
  edits: SourceEdit[],
): string {
  if (format === 'json') {
    const indent = content.match(/\n([\t ]+)\S/)?.[1] ?? '';
    const eol = content.includes('\r\n') ? '\r\n' : '\n';
    const encode = (edit: SourceEdit, baseIndent: string): string => {
      let replacement: unknown = edit.value;
      const type = edit.mapping.type;
      if (type !== 'string') {
        try {
          replacement = JSON.parse(edit.value!);
        } catch {
          return fail('SOURCE_INVALID_VALUE');
        }
        const valid =
          type === 'null'
            ? replacement === null
            : type === 'array'
              ? Array.isArray(replacement)
              : type === 'object'
                ? !!replacement &&
                  typeof replacement === 'object' &&
                  !Array.isArray(replacement)
                : typeof replacement === type &&
                  (type !== 'number' || Number.isFinite(replacement));
        if (!valid) return fail('SOURCE_INVALID_VALUE');
      }
      return JSON.stringify(replacement, null, indent).replace(
        /\n/g,
        eol + baseIndent,
      );
    };
    const rootArray = edits.find((edit) => edit.mapping.rootArray);
    if (rootArray)
      return (
        (content.startsWith('\uFEFF') ? '\uFEFF' : '') +
        (rootArray.value === undefined ? '[]' : encode(rootArray, '')) +
        (content.endsWith('\n') ? eol : '')
      );
    // Patch only top-level value spans. Untouched values, numeric-key ordering,
    // whitespace and nested formatting survive byte-for-byte.
    const fields = jsonFields(content);
    const opening = content.indexOf('{');
    const closing = content.lastIndexOf('}');
    const chunks: string[] = [];
    const found = new Set<string>();
    for (const field of fields) {
      const edit = edits.find((item) => item.mapping.key === field.key);
      if (edit) found.add(field.key);
      if (edit && edit.value === undefined) continue;
      const baseIndent = field.leading.match(/(?:^|\n)([\t ]*)$/)?.[1] ?? '';
      chunks.push(
        field.leading +
          content.slice(field.start, field.valueStart) +
          (edit
            ? encode(edit, baseIndent)
            : content.slice(field.valueStart, field.end)),
      );
    }
    for (const edit of edits)
      if (!found.has(edit.mapping.key) && edit.value !== undefined) {
        const leading =
          fields[0]?.leading ??
          (content.includes('\n') ? eol + (indent || '  ') : '');
        const baseIndent = leading.match(/(?:^|\n)([\t ]*)$/)?.[1] ?? '';
        chunks.push(
          leading +
            JSON.stringify(edit.mapping.key) +
            (indent ? ': ' : ':') +
            encode(edit, baseIndent),
        );
      }
    const trailing = fields.length
      ? content.slice(fields.at(-1)!.end, closing)
      : content.slice(opening + 1, closing);
    return (
      content.slice(0, opening + 1) +
      chunks.join(',') +
      trailing +
      content.slice(closing)
    );
  }
  let output = content;
  const found = new Set<string>();
  for (const match of assignments(content).reverse()) {
    const edit = edits.find((e) => e.mapping.key === match[1]);
    if (!edit) continue;
    found.add(match[1]);
    let replacement = '';
    if (edit.value !== undefined) {
      const prefix = match[0].match(
        /^[ \t\uFEFF]*(?:export[ \t]+)?[\w.-]+[ \t]*(?:=|:[ \t]+)[ \t]*/,
      )![0];
      const raw = match[0].slice(prefix.length);
      const quote = raw[0];
      let end = 0;
      if (/^['"`]/.test(raw)) {
        for (end = 1; end < raw.length; end++) {
          if (raw[end] === '\\') {
            end++;
            continue;
          }
          if (raw[end] === quote) {
            end++;
            break;
          }
        }
      } else
        end =
          raw.indexOf('#') < 0
            ? raw.trimEnd().length
            : raw.slice(0, raw.indexOf('#')).trimEnd().length;
      const value = edit.value;
      let encoded: string;
      if (
        (quote === "'" || quote === '`') &&
        !value.includes(quote) &&
        !value.endsWith('\\')
      )
        encoded = quote + value + quote;
      else if (
        quote !== '"' &&
        !/^['"`]/.test(raw) &&
        /^[^\s#'"`\\]*$/.test(value)
      )
        encoded = value;
      else
        encoded =
          '"' +
          value
            .replace(/\\/g, '\\\\')
            .replace(/"/g, '\\"')
            .replace(/\n/g, '\\n')
            .replace(/\r/g, '\\r')
            .replace(/\t/g, '\\t') +
          '"';
      replacement = prefix + encoded + raw.slice(end);
    } else {
      const raw = match[0].replace(
        /^[ \t\uFEFF]*(?:export[ \t]+)?[\w.-]+[ \t]*(?:=|:[ \t]+)[ \t]*/,
        '',
      );
      let end = 0;
      if (/^['\"`]/.test(raw)) {
        for (end = 1; end < raw.length; end++) {
          if (raw[end] === '\\') {
            end++;
            continue;
          }
          if (raw[end] === raw[0]) {
            end++;
            break;
          }
        }
      }
      replacement = raw.slice(end).match(/#[^\r\n]*$/)?.[0] ?? '';
    }
    output =
      output.slice(0, match.index) +
      replacement +
      output.slice(match.index! + match[0].length);
  }
  for (const edit of edits)
    if (!found.has(edit.mapping.key) && edit.value !== undefined) {
      const eol = content.includes('\r\n') ? '\r\n' : '\n';
      if (output && !output.endsWith('\n')) output += eol;
      output += `${edit.mapping.key}=${JSON.stringify(edit.value)}${eol}`;
    }
  return output;
}
export function readCredentialSource(
  file: string,
  roots?: string | string[],
  dataDir?: string,
) {
  const resolved = validateCredentialSourcePath(file, roots, dataDir);
  const fd = fs.openSync(
    resolved,
    fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK,
  );
  try {
    const stat = fs.fstatSync(fd);
    const current = fs.statSync(resolved);
    if (
      !stat.isFile() ||
      stat.size > 256 * 1024 ||
      stat.uid !== process.getuid?.() ||
      stat.mode & 0o022 ||
      stat.ino !== current.ino ||
      stat.dev !== current.dev
    )
      return fail('SOURCE_UNSAFE_FILE');
    const buffer = Buffer.alloc(256 * 1024 + 1);
    let count = 0;
    while (count < buffer.length) {
      const read = fs.readSync(fd, buffer, count, buffer.length - count, null);
      if (!read) break;
      count += read;
    }
    if (count > 256 * 1024) return fail('SOURCE_TOO_LARGE');
    const bytes = buffer.subarray(0, count);
    if (!isUtf8(bytes)) return fail('SOURCE_PARSE_ERROR');
    return { content: bytes.toString('utf8'), stat, resolved };
  } finally {
    fs.closeSync(fd);
  }
}
export function writeCredentialSource(
  file: string,
  content: string,
  expectedHash: string,
  roots?: string | string[],
  dataDir?: string,
): void {
  if (Buffer.byteLength(content) > 256 * 1024) return fail('SOURCE_TOO_LARGE');
  const original = readCredentialSource(file, roots, dataDir);
  if (credentialFileHash(original.content) !== expectedHash)
    return fail('SOURCE_CHANGED');
  const temp = path.join(
    path.dirname(file),
    `.credential-sync-${crypto.randomUUID()}.tmp`,
  );
  let fd: number | undefined;
  try {
    fd = fs.openSync(temp, 'wx', 0o600);
    fs.writeFileSync(fd, content);
    fs.fchownSync(fd, original.stat.uid, original.stat.gid);
    fs.fchmodSync(fd, original.stat.mode & 0o777);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    const current = readCredentialSource(file, roots, dataDir);
    if (credentialFileHash(current.content) !== expectedHash)
      return fail('SOURCE_CHANGED');
    fs.renameSync(temp, file);
    const dir = fs.openSync(path.dirname(file), 'r');
    try {
      fs.fsyncSync(dir);
    } finally {
      fs.closeSync(dir);
    }
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    fs.rmSync(temp, { force: true });
  }
}

export function validateCredentialSyncRoots(
  roots: string[],
  dataDir = DATA_DIR,
): string[] {
  return [
    ...new Set(
      roots.map((root) => {
        if (!path.isAbsolute(root)) return fail('SOURCE_PATH_ABSOLUTE');
        try {
          const resolved = fs.realpathSync(root);
          if (!fs.statSync(resolved).isDirectory())
            return fail('SOURCE_NOT_DIRECTORY');
          if (
            resolved === path.parse(resolved).root ||
            [installDir, path.join(dataDir, 'config')].some((dir) =>
              inside(resolved, canonical(dir)),
            )
          )
            return fail('SOURCE_FORBIDDEN_PATH');
          return resolved;
        } catch (error) {
          if (error instanceof CredentialSourceError) throw error;
          return fail('SOURCE_UNREADABLE');
        }
      }),
    ),
  ];
}
