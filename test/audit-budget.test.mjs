// 审计预算测试：auditRequest 只扫最近 auditMaxMessages 条，0=全量。
import assert from 'node:assert';
import { resolveConfig, buildFullRules } from '../index.js';
import { createRegistry, auditRequest } from '../masking.js';

let pass = 0;
const ok = (n, c, d = '') => {
  assert.ok(c, n + (d ? ` :: ${d}` : ''));
  console.log('ok  ', n);
  pass += 1;
};
const mkCtx = (cfg) => ({ config: cfg, disabledRules: new Set(cfg.disabledRules), registry: createRegistry() });

// 第一条（较早）含敏感手机号，最后两条不含。
const messages = [
  { role: 'user', content: [{ type: 'text', text: '手机号 13800001111' }] },
  { role: 'assistant', content: [{ type: 'text', text: '收到' }] },
  { role: 'user', content: [{ type: 'text', text: '普通的一行文本' }] },
];

const cfgTail = resolveConfig({ auditMaxMessages: 2 });
const vTail = auditRequest({ messages }, buildFullRules(cfgTail), mkCtx(cfgTail));
ok('auditMaxMessages=2 只扫尾部 → 不命中旧敏感', vTail.level === 'PASS', vTail.level);

const cfgAll = resolveConfig({ auditMaxMessages: 0 });
const vAll = auditRequest({ messages }, buildFullRules(cfgAll), mkCtx(cfgAll));
ok('auditMaxMessages=0 全量 → 命中旧敏感', vAll.level !== 'PASS', vAll.level);

ok('默认 auditMaxMessages=8', resolveConfig({}).auditMaxMessages === 8);
ok('负值回落为 8', resolveConfig({ auditMaxMessages: -3 }).auditMaxMessages === 8);

console.log(`\nALL PASS (${pass})`);
