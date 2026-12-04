// 占位符样式测试：category={{XXX}}（默认，可区分/可逆） vs stars=*****（给中转/厂商看）。
import assert from 'node:assert';
import { resolveConfig, buildFullRules } from '../index.js';
import { createRegistry, runSanitize } from '../masking.js';

let pass = 0;
const ok = (name, cond, detail = '') => {
  assert.ok(cond, name + (detail ? ` :: ${detail}` : ''));
  console.log('ok  ', name);
  pass += 1;
};
const ctxFor = (cfg) => ({ config: cfg, disabledRules: new Set(cfg.disabledRules), registry: createRegistry() });

const cfgC = resolveConfig({});
ok('默认 placeholderStyle=category', cfgC.placeholderStyle === 'category');
const rC = runSanitize('手机号 13800138000', buildFullRules(cfgC), ctxFor(cfgC));
ok('category 输出 {{PHONE_NO}}', rC.content.includes('{{PHONE_NO}}'), rC.content);

const cfgS = resolveConfig({ placeholderStyle: 'stars' });
ok('显式 stars 生效', cfgS.placeholderStyle === 'stars');
const rS = runSanitize('手机号 13800138000', buildFullRules(cfgS), ctxFor(cfgS));
ok('stars 输出含 *****', rS.content.includes('*****'), rS.content);
ok('stars 不含 {{ 占位符', !rS.content.includes('{{'), rS.content);
ok('stars 恰为五个星号', rS.content.includes('*****') && !rS.content.includes('******'), rS.content);

const rb = runSanitize('账户余额 1234.56 元', buildFullRules(cfgS), ctxFor(cfgS));
ok('stars 保留标签与星号', rb.content.includes('账户余额') && rb.content.includes('*****'), rb.content);

console.log(`\nALL PASS (${pass})`);
