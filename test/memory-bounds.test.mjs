// 内存边界回归：高熵误报不再让计数/日志无界膨胀；引号包裹的路径与哈希不误判。
// Regression for the host OOM: high-entropy false positives must not grow
// counts/hits/logs without bound, and quoted paths/hashes must not be masked.
import { resolveConfig, createRegistry, scanText, structuredLog, isHighEntropy, buildFullRules } from '../index.js';

let failures = 0;
const check = (label, ok, detail = '') => {
  if (!ok) failures += 1;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}${detail ? ' → ' + detail : ''}`);
};

console.log('== 高熵：引号包裹的路径/哈希不误判 ==');
check('quoted windows path', isHighEntropy('"D:\\\\AIWork\\\\proj\\\\test_x.py":') === false);
check('quoted sha256', isHighEntropy('"d290bd6f562f0de18e88576c96ca5125854c4031b8895126330ea0f41157698f",') === false);
check('bare sha256', isHighEntropy('d290bd6f562f0de18e88576c96ca5125854c4031b8895126330ea0f41157698f') === false);
check('quoted unix path', isHighEntropy('"/home/user/project/src/app.js":') === false);
check('genuine high-entropy secret still flagged', isHighEntropy('Zx9$Kq2!Lm7@Nv4#Rt8%Wp1&') === true);

console.log('\n== 大文本：hits 有上限 ==');
const config = resolveConfig({});
config.disabledRulesSet = new Set(config.disabledRules);
const rules = buildFullRules(config);
const mk = (i) => `Ab3$Cd7!Ef9@Gh2#Ij5%Kl${String(i).padStart(4, '0')}`; // 唯一、非 hex、含符号
const bigText = Array.from({ length: 1200 }, (_, i) => mk(i)).join(' ');
const ctx = () => ({ config, disabledRules: config.disabledRulesSet, registry: createRegistry() });
const r = scanText(bigText, rules, ctx());
check('bigText hits bounded <= 200', r.hits.length <= 200, `hits=${r.hits.length}`);
check('bigText level not PASS', r.level !== 'PASS', r.level);

console.log('\n== 结构化日志：counts 截断 ==');
const many = {};
for (let i = 0; i < 300; i += 1) many[`{{X_${i}}}`] = i + 1;
const line = structuredLog(
  { level: 'BLOCK', kinds: new Set(['可疑长串']), hits: [{ ruleId: 'high-entropy', kind: '可疑长串', preview: 'abc***' }], counts: many },
  'unit',
  'deadbeef',
);
check('log line length bounded < 4000', line.length < 4000, `len=${line.length}`);
check('log line has truncation marker', line.includes('…(+'), '');

console.log(`\n${failures === 0 ? 'ALL PASS' : `${failures} FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
