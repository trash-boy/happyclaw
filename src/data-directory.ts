import path from 'node:path';

/** Shared by the server and maintenance commands; relative to the install root. */
export const DATA_DIR = path.resolve(process.cwd(), 'data');
