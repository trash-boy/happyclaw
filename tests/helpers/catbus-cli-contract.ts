import help from '../fixtures/catbus-cli-0.3.0-help.json';

type Option = { type: 'string' | 'boolean'; short?: string };

// Captured from npm catbus-cli@0.3.0's real --help output. Keep the text so
// option names, aliases and value arity are derived rather than hand-maintained.
export const catbusHelp: Record<string, string> = help;
export function helpOptions(text: string): Record<string, Option> {
  return Object.fromEntries(
    text.split('\n').flatMap((line) => {
      const match = /^\s+(?:-([a-z]),\s+)?--([a-z][\w-]*)(\s+<[^>]+>)?/.exec(
        line,
      );
      if (!match) return [];
      return [
        [
          match[2],
          {
            type: match[3] ? 'string' : 'boolean',
            ...(match[1] ? { short: match[1] } : {}),
          },
        ],
      ];
    }),
  );
}
export function commandOptions(platform: string, action: string) {
  return {
    ...helpOptions(catbusHelp['--help']),
    ...helpOptions(catbusHelp[`${platform} auth ${action} --help`]),
  };
}
