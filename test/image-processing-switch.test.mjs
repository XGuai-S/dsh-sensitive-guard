// 图片处理总开关（imageProcessing）配置测试 / master-switch config tests.
//
// 验证默认关闭、显式布尔开启、非布尔值不开启，以及与 ocr/enabled 相互独立。
// Verifies the default is off, a strict boolean true opts in, non-boolean values do
// not opt in, and the switch is independent of ocr/enabled.

import assert from 'node:assert';
import { resolveConfig } from '../index.js';

let pass = 0;
const ok = (name, cond) => {
  assert.ok(cond, name);
  console.log('ok  ', name);
  pass += 1;
};

ok('imageProcessing 默认 false', resolveConfig({}).imageProcessing === false);
ok('未设置时（仅 ocr:true）仍为 false', resolveConfig({ ocr: true }).imageProcessing === false);
ok('imageProcessing=true 显式开启', resolveConfig({ imageProcessing: true }).imageProcessing === true);
ok("imageProcessing='true' 字符串不开启", resolveConfig({ imageProcessing: 'true' }).imageProcessing === false);
ok('imageProcessing 与 ocr 独立', resolveConfig({ imageProcessing: true, ocr: false }).imageProcessing === true);
ok('imageProcessing 默认不影响 enabled', resolveConfig({}).enabled === true);
ok('imageProcessing=false 时 ocr 仍为 true', resolveConfig({ imageProcessing: false }).ocr === true);

console.log(`\nALL PASS (${pass})`);
