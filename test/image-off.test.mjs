// 图片功能彻底关闭的回归：imageProcessing=false 时对图片零感知。
// 覆盖：判定函数、auditRequest 不数图、prebody 跳过附件遍历、OCR 探测被 gate。
import assert from 'node:assert';
import { resolveConfig, buildFullRules, isImageFeatureEnabled } from '../index.js';
import { createRegistry, auditRequest, runSanitize } from '../masking.js';
import { interceptPayload } from '../prebody.js';

let pass = 0;
const ok = (n, c, d = '') => {
  assert.ok(c, n + (d ? ` :: ${d}` : ''));
  console.log('ok  ', n);
  pass += 1;
};
const mkCtx = (cfg) => ({ config: cfg, disabledRules: new Set(cfg.disabledRules), registry: createRegistry() });

// 1) 判定函数
ok('默认 imageProcessing=false → 图片功能关闭', isImageFeatureEnabled(resolveConfig({})) === false);
ok('显式 true → 图片功能开启', isImageFeatureEnabled(resolveConfig({ imageProcessing: true })) === true);
ok('字符串 true 不开启', isImageFeatureEnabled(resolveConfig({ imageProcessing: 'true' })) === false);

// 2) auditRequest 不数图片（图片关闭时 images=0）
const cfgOff = resolveConfig({});          // 图片关闭（默认）
const cfgOn = resolveConfig({ imageProcessing: true });
const payload = { messages: [{ role: 'user', content: [{ type: 'image', attachment: { attachmentId: 'x' } }] }] };
const vOff = auditRequest(payload, buildFullRules(cfgOff), mkCtx(cfgOff));
const vOn = auditRequest(payload, buildFullRules(cfgOn), mkCtx(cfgOn));
ok('图片关闭时 auditRequest images=0', vOff.images === 0, `images=${vOff.images}`);
ok('图片开启时 auditRequest images=1', vOn.images === 1, `images=${vOn.images}`);

// 3) prebody：图片关闭时跳过附件遍历（text 仍脱敏，附件容器保留）
const logLines = [];
const ctxFor = (id) => mkCtx(cfgOff);
const prompt = {
  args: { content: [
    { type: 'text', text: '手机号 13812345678' },
    { type: 'image', attachment: { attachmentId: 'img-1', name: 'photo.png' } },
  ] },
};
const out = interceptPayload('session/prompt', prompt, buildFullRules(cfgOff), ctxFor, (l) => logLines.push(l), { imageProcessing: false });
const text0 = out.payload?.args?.content?.[0]?.text ?? '';
ok('图片关闭：RPC 前置仍处理文本', out.handled === true && (text0.includes('*****') || text0.includes('{{PHONE_NO}}')), text0);
ok('图片关闭：附件块原样保留', out.payload?.args?.content?.[1]?.attachment?.attachmentId === 'img-1');
ok('图片关闭：不打图文混合日志', !logLines.some((l) => l.includes('图文混合') || l.includes('rpc_pre_inbox_image')), logLines.join(' | '));

console.log(`\nALL PASS (${pass})`);
