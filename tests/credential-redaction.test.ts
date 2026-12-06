import { expect, test } from 'vitest';
import {
  registerCredentialSecret,
  redactCredentialObject,
  redactCredentialSecrets,
} from '../src/credential-redaction.js';
test('literal secrets and JSON-escaped values are redacted without reprocessing replacements', () => {
  registerCredentialSecret('literal.*[token]');
  registerCredentialSecret('line\nbreak');
  registerCredentialSecret('REDACTED');
  expect(redactCredentialSecrets('literal.*[token]')).toBe('[REDACTED]');
  expect(redactCredentialSecrets(JSON.stringify('line\nbreak'))).toBe(
    '"[REDACTED]"',
  );
});
test('overlapping credentials prefer the whole value and keep stream protocol identifiers', () => {
  registerCredentialSecret('thinking_delta');
  registerCredentialSecret('long-secret-value');
  registerCredentialSecret('secret');
  expect(redactCredentialSecrets('long-secret-value')).toBe('[REDACTED]');
  expect(
    redactCredentialObject({
      eventType: 'thinking_delta',
      text: 'long-secret-value',
    }),
  ).toEqual({ eventType: 'thinking_delta', text: '[REDACTED]' });
});
