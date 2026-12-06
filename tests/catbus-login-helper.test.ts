import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { afterEach, beforeEach, expect, test } from 'vitest';
let tmp: string, fake: string;
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fake-catbus-'));
  fake = path.join(tmp, 'catbus.mjs');
  fs.writeFileSync(
    fake,
    `#!${process.execPath}
import fs from 'node:fs';import path from 'node:path';
const a=process.argv.slice(2),platform=a[0],home=process.env.CATBUS_HOME;
const opt=(k)=>a[a.indexOf(k)+1];
const send=(data)=>console.log(JSON.stringify({ok:true,data}));
if(a.includes('status'))send({logged_in:true,expires_at:'2031-01-01T00:00:00Z'});
else if(a.includes('--phone')){
  if(opt('--phone')!=='synthetic-phone')process.exit(2);
  fs.writeFileSync(path.join(home,'sms-state'),'sent');send({sent:true});
}else{
  if(a.includes('--code') && (!fs.existsSync(path.join(home,'sms-state'))||opt('--code')!=='synthetic-code'))process.exit(3);
  if(opt('--method')==='qrcode'){
    const dir=path.join(home,'cache',platform);fs.mkdirSync(dir,{recursive:true});fs.writeFileSync(path.join(dir,'qrcode.png'),Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl2w1sAAAAASUVORK5CYII=','base64'));
    console.error('QR terminal art (private details must not be forwarded)');
    await new Promise(r=>setTimeout(r,300));
  }
  if(a.includes('--cookie')) {let input='';for await(const c of process.stdin)input+=c;if(input!=='synthetic-cookie-answer')process.exit(4);}
  const dir=path.join(home,'auth',platform,'web');fs.mkdirSync(dir,{recursive:true});fs.writeFileSync(path.join(dir,'happyclaw.json'),JSON.stringify({schema:1,platform,endpoint:'web',account:'happyclaw',user:{id:'synthetic-user',name:'Synthetic'},scopes:{main:{cookies:[{name:'sid',value:'synthetic-cookie-result',expires:2000000000}]}}}));
  send({account:'happyclaw'});
}
`,
    { mode: 0o700 },
  );
});
afterEach(() => fs.rmSync(tmp, { recursive: true, force: true }));
async function run(method: string) {
  const child = spawn(
    process.execPath,
    [
      'scripts/login-helpers/catbus-login.mjs',
      '--platform',
      'xhs',
      '--catbus',
      fake,
    ],
    {
      cwd: process.cwd(),
      env: { PATH: process.env.PATH, HOME: tmp },
      stdio: ['pipe', 'pipe', 'pipe'],
    },
  );
  const events: Array<Record<string, unknown>> = [];
  let stderr = '',
    pending = '';
  child.stderr.on('data', (chunk) => (stderr += chunk));
  child.stdout.on('data', (chunk) => {
    pending += chunk.toString();
    let newline: number;
    while ((newline = pending.indexOf('\n')) >= 0) {
      const event = JSON.parse(pending.slice(0, newline));
      pending = pending.slice(newline + 1);
      events.push(event);
      if (event.type === 'prompt')
        child.stdin.write(
          JSON.stringify({
            type: 'answer',
            id: event.id,
            value:
              event.id === 'phone'
                ? 'synthetic-phone'
                : event.id === 'sms_code'
                  ? 'synthetic-code'
                  : 'synthetic-cookie-answer',
          }) + '\n',
        );
    }
  });
  child.stdin.write(
    JSON.stringify({ type: 'start', app: 'test', method }) + '\n',
  );
  const exit = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', resolve);
  });
  return { events, stderr, exit };
}
test.each(['qrcode', 'sms', 'cookie'])(
  'fake catbus translates %s login and reads credentials from isolated store',
  async (method) => {
    const { events, stderr, exit } = await run(method);
    expect(exit).toBe(0);
    expect(stderr).toBe('');
    expect(events.at(-1)).toEqual({
      type: 'result',
      values: {
        cookie: 'sid=synthetic-cookie-result',
        user_id: 'synthetic-user',
        nickname: 'Synthetic',
      },
      expires_at: '2031-01-01T00:00:00.000Z',
    });
    if (method === 'qrcode')
      expect(events).toContainEqual(
        expect.objectContaining({
          type: 'qr',
          image: expect.stringMatching(/^data:image\/png;base64,/),
        }),
      );
    if (method === 'sms')
      expect(
        events.filter((e) => e.type === 'prompt').map((e) => e.id),
      ).toEqual(['phone', 'sms_code']);
    if (method === 'cookie')
      expect(events).toContainEqual(
        expect.objectContaining({
          type: 'prompt',
          id: 'cookie',
          kind: 'password',
        }),
      );
    expect(JSON.stringify(events)).not.toContain('private details');
    expect(JSON.stringify(events)).not.toContain('synthetic-code');
  },
);
test('unsupported method yields protocol error without launching catbus', async () => {
  const r = await run('password');
  expect(r.exit).toBe(1);
  expect(r.events.at(-1)).toMatchObject({ type: 'error' });
});
