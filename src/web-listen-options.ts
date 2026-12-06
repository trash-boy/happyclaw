/** Omitting hostname preserves the Node adapter's upstream default. */
export function webListenOptions(
  port: number,
  env: { WEB_HOST?: string } = process.env,
) {
  return { port, ...(env.WEB_HOST ? { hostname: env.WEB_HOST } : {}) };
}
