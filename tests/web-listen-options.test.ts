import { expect, test } from 'vitest';
import { webListenOptions } from '../src/web-listen-options.js';
test('WEB_HOST opts into an explicit hostname without changing the default', () => {
  expect(webListenOptions(3000, {})).toEqual({ port: 3000 });
  expect(webListenOptions(3000, { WEB_HOST: '' })).not.toHaveProperty(
    'hostname',
  );
  expect(webListenOptions(3000, { WEB_HOST: '127.0.0.1' })).toEqual({
    port: 3000,
    hostname: '127.0.0.1',
  });
  expect(webListenOptions(3000, { WEB_HOST: '::1' }).hostname).toBe('::1');
});
