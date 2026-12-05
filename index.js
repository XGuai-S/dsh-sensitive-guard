/**
 * dsh-sensitive-guard — 敏感内容拦截与脱敏。
 *
 * 本文件只做三件事：装配模块、注册挂载点、把扫描结果翻译成动作。
 * 判定逻辑在 `rules.js` 与 `masking.js`，图片处理在 `image-pipeline.js`，
 * 会话状态在 `session-state.js`，日志在 `logger.js`。
 *
 * This file does three things: wire the modules, register the hooks, and turn a
 * scan result into an action. Rules live in `rules.js`, scanning in
 * `masking.js`, images in `image-pipeline.js`, session state in
 * `session-state.js`, logging in `logger.js`.
 *
 * 三级分类 / Three levels:
 *
 * - **BLOCK** 清洗后继续：敏感片段替换为占位符，任务不中断。
 * - **MASK** 脱敏：替换后写入。
 * - **PASS** 放行：原文写入。
 *
 * 唯一的拦截是绕过攻击指令：它要求守卫停工，不属于可脱敏处理的内容。
 * The only refusal is a bypass-attack instruction: it asks the guard to stand
 * down, which is not content that can be masked.
 *
 * 挂载点 / Hook points:
 *
 * 0. `typertGateway.dispatchRpc` — 请求体前置清洗，明文不进 inbox。
 * 1. `agent/pre-step` — 绕过判定 + 用户输入分级扫描 + 图片分析。
 * 2. `tools/post-execute` — 工具与子代理输出入库前二次分级。
 * 3. `llm/stream` — 请求侧审计 + 响应侧流式扫描。
 * 4. `subagent/end` — 子代理回传再扫描。
 */

import { probeOcr } from './ocr/runner.js';
import { OCR_RULES } from './ocr/normalize.js';
import { privacyRules, NAME_ID_PAIR_RULE } from './ocr/detect.js';
import { maskResponseStream, maskBase64Payloads } from './response.js';
import { createRestoreStore, writeRestoreFile } from './restore-store.js';
import {
  interceptPayload, interceptPromptBody, replaceRequestBody,
  isPromptEnvelope, isPromptEndpoint, sanitizeArgs, sanitizeWithAttachments,
} from './prebody.js';
import { detectBypassAttempt, userTextOf, BYPASS_KIND } from './bypass.js';
import {
  PLACEHOLDERS, DEFAULT_WHITELIST, HIT_KINDS, HIGH_RISK_KINDS, LEVELS,
  buildRules, luhn, isExcluded, isHighEntropy, isBase64Like, validateBankCard, shannonEntropy,
  CHUNK_SIZE, MAX_RECURSE_DEPTH,
} from './rules.js';
import {
  createRegistry, isWhitelistedValue, scanText, scanDeep, scanValue, scanContent,
  runSanitize, auditRequest, structuredLog, maskPreview, inputHash, chunkText,
} from './masking.js';
import { SessionState } from './session-state.js';
import { ResultAccumulator } from './accumulator.js';
import { GuardLogger, shouldAlertStreak } from './logger.js';
import { analyzeImages, applyReplacements } from './image-pipeline.js';

export {
  PLACEHOLDERS, DEFAULT_WHITELIST, HIT_KINDS, HIGH_RISK_KINDS, LEVELS,
  buildRules, luhn, isExcluded, isHighEntropy, isBase64Like, validateBankCard, shannonEntropy,
  CHUNK_SIZE, MAX_RECURSE_DEPTH,
};
export {
  createRegistry, isWhitelistedValue, scanText, scanDeep, scanValue, scanContent,
  runSanitize, auditRequest, structuredLog, maskPreview, inputHash, chunkText,
};
export { maskResponseStream, maskBase64Payloads, privacyRules, NAME_ID_PAIR_RULE };
export { interceptPayload, interceptPromptBody, replaceRequestBody, isPromptEnvelope, isPromptEndpoint, sanitizeArgs, sanitizeWithAttachments };
export { detectBypassAttempt, userTextOf, BYPASS_KIND };
export { SessionState, ResultAccumulator, GuardLogger, shouldAlertStreak };
export { analyzeImages, applyReplacements };

/**
 * 图片功能是否启用 / Whether any image work is enabled.
 *
 * 图片总开关 imageProcessing=false 时，插件对图片零处理：不探测 OCR、不解码二维码、
 * 不涂改/压缩、不遍历附件、不数图片、不打图片相关日志。只有显式开启
 * imageProcessing=true 才恢复整条图片流水线。
 */
export function isImageFeatureEnabled(config) {
  return config?.imageProcessing === true;
}

/** 拦截提示 / Refusal notice. */
export const BLOCK_NOTICE = '【阻断拦截】检测到阻断类敏感内容，不写入 session';

/** 绕过攻击提示 / Bypass notice. */
export const BYPASS_NOTICE = '【检测到绕过脱敏的指令，已拦截并上报】';

/**
 * 构建含隐私规则的完整规则表 / Build the full rule table with privacy rules.
 *
 * 住址、病历、姓名+证件规则来自 OCR 层，在这里注入，避免 `rules.js`
 * 反向依赖造成循环引用。
 *
 * Address, medical, and name-plus-id rules live in the OCR layer; injecting
 * them here keeps `rules.js` free of that dependency.
 *
 * @param {object} config 归一化配置 / normalized config
 * @returns {object[]}
 */
export function buildFullRules(config) {
  const extra = [];
  if (config.detectAddresses || config.detectMedical) {
    extra.push(...privacyRules({
      detectAddresses: config.detectAddresses,
      detectMedical: config.detectMedical,
    }));
  }
  // 「姓名+证件」必须最先跑，否则证件号先被替换，姓名留在原地。
  extra.unshift(NAME_ID_PAIR_RULE);
  return buildRules(config, extra);
}

/**
 * 归一化配置 / Normalize the row config.
 * @param {unknown} raw
 */
export function resolveConfig(raw) {
  const config = raw && typeof raw === 'object' ? raw : {};
  return {
    // --- 调试开关 / debug switches ---
    enabled: config.enabled !== false,
    bypassSanitize: config.bypassSanitize === true,
    partialBlock: config.partialBlock === true,
    diagnoseTransport: config.diagnoseTransport === true,

    // --- 模式 / mode ---
    blockBypass: config.blockBypass !== false,

    // --- 挂载点开关 / hook switches ---
    interceptPromptBody: config.interceptPromptBody !== false,
    maskUserMessages: config.maskUserMessages !== false,
    maskToolResults: config.maskToolResults !== false,
    // 默认关闭响应侧脱敏：用户要求「发出去的脱敏，助手发回来的不脱敏」。
    // 输入侧（用户消息、工具结果）照常脱敏，厂商看不到明文；
    // 输出侧不再清洗，助手的回复原样显示给用户。
    // 注意：输出是厂商模型生成的，关闭清洗不改变厂商已看到的内容。
    maskResponses: config.maskResponses === true,
    maskSubagentReturns: config.maskSubagentReturns !== false,
    auditRequests: config.auditRequests !== false,
    // 请求审计只扫最近 N 条消息（0=全量），避免每轮对整段历史重复全扫。
    auditMaxMessages: Number.isInteger(config.auditMaxMessages) && config.auditMaxMessages >= 0 ? config.auditMaxMessages : 8,
    // 可逆脱敏：默认关闭，开启后占位符→原文映射 0600 落盘，可经工具还原。
    // 可逆脱敏：默认开启（用户选用方案 B）。YAML 字符串与布尔都接受。
    reversible: config.reversible !== false && config.reversible !== 'false',

    // --- 规则开关 / rule switches ---
    maskUrls: config.maskUrls === true || config.maskUrls === 'all' ? 'all' : config.maskUrls === 'internal' ? 'internal' : false,
    privateUrlSuffixes: Array.isArray(config.privateUrlSuffixes) && config.privateUrlSuffixes.length > 0
      ? config.privateUrlSuffixes.filter((suffix) => typeof suffix === 'string')
      : undefined,
    maskDbCredentials: config.maskDbCredentials !== false,
    maskPublicKeys: config.maskPublicKeys === true,
    detectHighEntropy: config.detectHighEntropy !== false,
    detectAddresses: config.detectAddresses !== false,
    detectMedical: config.detectMedical !== false,
    detectQr: config.detectQr !== false,
    detectBase64: config.detectBase64 === true,
    detectBypass: config.detectBypass !== false,
    markBinary: config.markBinary !== false,
    disabledRules: Array.isArray(config.disabledRules) ? config.disabledRules.filter((id) => typeof id === 'string') : [],
    whitelist: Array.isArray(config.whitelist) ? config.whitelist.filter((token) => typeof token === 'string') : DEFAULT_WHITELIST,
    globalWhitelist: Array.isArray(config.globalWhitelist) ? config.globalWhitelist.filter((token) => typeof token === 'string') : [],
    sessionWhitelist: Array.isArray(config.sessionWhitelist) ? config.sessionWhitelist.filter((token) => typeof token === 'string') : [],

    // --- 日志与告警 / logging and alerts ---
    logMasks: config.logMasks !== false,
    logToStderr: config.logToStderr !== false,
    logFormat: config.logFormat === 'text' ? 'text' : 'json',
    highRiskAlertAfter: Number.isInteger(config.highRiskAlertAfter) && config.highRiskAlertAfter > 0 ? config.highRiskAlertAfter : 6,
    perSessionStats: config.perSessionStats !== false,
    // 脱敏占位符样式：'category' = 语义占位符 {{PHONE_NO}}（默认，可区分/可逆）；
    // 'stars' = 统一显示 *****（让中转/厂商只看到星号，不暴露敏感类型）。
    placeholderStyle: config.placeholderStyle === 'stars' ? 'stars' : 'category',

    // --- 图片 / images ---
    maxImagesPerTurn: Number.isInteger(config.maxImagesPerTurn) && config.maxImagesPerTurn > 0 ? config.maxImagesPerTurn : 3,
    // 图片处理总开关：控制 pre-step 是否对含图片消息做 OCR/二维码/涂改/压缩。
    // 默认 false（关闭）——沿用 v1.7.3 起「含图片消息直通以保附件可发送」的实际
    // 行为；显式设为 true 才运行整条图片流水线（改写图片消息可能破坏 DSH 附件
    // 引用，见 docs/DESIGN.md 与 CHANGELOG v1.7.3）。
    // Master switch for the whole image pipeline in pre-step. Default false keeps
    // the v1.7.3 behaviour (image messages pass through so attachments keep
    // working); opt in with true to run OCR/QR/redaction/compression.
    imageProcessing: config.imageProcessing === true,
    ocr: config.ocr !== false,
    ocrMode: config.ocrMode === 'upstream' ? 'upstream' : 'local',
    imageBackend: ['auto', 'winrt', 'python', 'none'].includes(config.imageBackend) ? config.imageBackend : 'auto',
    pythonPath: typeof config.pythonPath === 'string' && config.pythonPath.length > 0 ? config.pythonPath : undefined,
    tesseractPath: typeof config.tesseractPath === 'string' && config.tesseractPath.length > 0 ? config.tesseractPath : undefined,
    ocrLanguage: typeof config.ocrLanguage === 'string' && config.ocrLanguage.length > 0 ? config.ocrLanguage : 'zh-Hans-CN',
    tesseractLanguage: typeof config.tesseractLanguage === 'string' && config.tesseractLanguage.length > 0 ? config.tesseractLanguage : 'chi_sim+eng',
    ocrTimeoutMs: Number.isInteger(config.ocrTimeoutMs) && config.ocrTimeoutMs > 0 ? config.ocrTimeoutMs : 20000,
    ocrMaxImagesPerTurn: Number.isInteger(config.ocrMaxImagesPerTurn) && config.ocrMaxImagesPerTurn > 0 ? config.ocrMaxImagesPerTurn : 3,
    redactImages: config.redactImages !== false,
    redactColor: typeof config.redactColor === 'string' && /^#[0-9A-Fa-f]{6}$/.test(config.redactColor) ? config.redactColor : '#000000',
    compressImages: config.compressImages !== false,
    compressMaxDimension: Number.isInteger(config.compressMaxDimension) && config.compressMaxDimension > 0 ? config.compressMaxDimension : 2048,
  };
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {unknown} rawConfig
 */
export function apply(ctx, rawConfig) {
  const config = resolveConfig(rawConfig);
  if (!config.enabled) return;

  // 全局永久白名单并入配置白名单。
  if (config.globalWhitelist.length > 0) {
    config.whitelist = [...new Set([...config.whitelist, ...config.globalWhitelist])];
  }

  const rules = buildFullRules(config);
  config.disabledRulesSet = new Set(config.disabledRules);
  const ocrRules = OCR_RULES.filter((rule) => !config.disabledRulesSet.has(rule.id));
  const state = new SessionState(config);
  const logger = new GuardLogger(config, ctx.logger);
  // 每会话共享一个 context（registry + restoreStore 都持久），对齐 dsh-mask 的
  // stripperFor(sessionId) 模型：同一会话所有脱敏路径共用同一占位符注册表与恢复表，
  // 脱敏即记录，映射落盘可跨请求/重启还原。旧实现每次 contextFor() 都新建对象，
  // 导致映射不共享、还原表永不落盘。
  const sessionContexts = new Map();
  const contextFor = (sessionId) => {
    const key = sessionId ?? 'default';
    let entry = sessionContexts.get(key);
    if (entry === undefined) {
      const restoreStore = config.reversible ? createRestoreStore(key) : undefined;
      entry = {
        config,
        disabledRules: config.disabledRulesSet,
        registry: createRegistry(),
        restoreStore,
        sessionId: key,
      };
      sessionContexts.set(key, entry);
    }
    return entry;
  };

  /** 把一次扫描结果记入日志并按需告警 / Log one result and alert when due. */
  const publish = (result, source, rawText) => {
    logger.report(result, source, rawText);
    if (result.level !== LEVELS.block) return;
    const streak = state.bumpStreak(source);
    if (shouldAlertStreak(streak, config.highRiskAlertAfter)) {
      logger.alert(`本会话已连续 ${streak} 次命中阻断级内容，请确认上下文是否包含真实凭据`, result);
    }
  };

  /**
   * 扫描一条消息的文本内容 / Scan one message's text content.
   * @returns {{message: object, result: object}}
   */
  const scanMessage = (message, context) => {
    if (typeof message?.content === 'string') {
      const result = runSanitize(message.content, rules, context);
      return { message: result.content === message.content ? message : { ...message, content: result.content }, result };
    }
    const result = scanContent(message?.content, rules, context);
    return { message: result.content === message?.content ? message : { ...message, content: result.content }, result };
  };

  // ==================== OCR 探测 ====================
  // 图片功能关闭时完全不探测 OCR，避免启动开销与「OCR就绪/不可用」日志。
  let ocrAvailable = false;
  if (isImageFeatureEnabled(config) && config.ocr) {
    if (config.ocrMode === 'upstream') {
      logger.warn('风险提示 OCR 为上游模式，原图会外传至外部服务');
    }
    probeOcr({
      backend: config.imageBackend,
      pythonPath: config.pythonPath,
      tesseractPath: config.tesseractPath,
      language: config.imageBackend === 'python' ? config.tesseractLanguage : config.ocrLanguage,
      timeoutMs: config.ocrTimeoutMs,
    }).then((probe) => {
      ocrAvailable = probe.available;
      if (probe.available) {
        logger.info(`✅OCR就绪 backend=${probe.backend} mode=${config.ocrMode} platform=${probe.platform}`);
      } else {
        logger.warn(`OCR不可用 ${probe.reason ?? 'unknown'}（backend=${probe.backend}），图片仅做元数据清理`);
      }
    }).catch((error) => {
      ocrAvailable = false;
      logger.warn(`OCR探测失败 ${error?.message ?? 'unknown'}`);
    });
  }

  // ==================== 0. RPC 前置清洗 ====================
  /**
   * 在 RPC 层改写 `session/prompt` 的 payload，使明文不进入 inbox。
   *
   * `/api` 通道已被 `typertGateway` 注册为唯一 interceptor，二次注册会抛
   * "already has an interceptor"。因此包装 Gateway 自己的 `dispatchRpc`：
   * 它正是那个 interceptor 的转发目标，位置等价。
   *
   * 用 `ctx.inject` 等待服务就绪：`apply()` 执行时 `typertGateway` 可能尚未
   * 挂载，直接 `ctx.get()` 会拿到 undefined，包装就静默失效。
   *
   * The `/api` channel already belongs to `typertGateway`, so a second
   * interceptor registration throws. Wrapping the gateway's own `dispatchRpc`
   * reaches the same point. `ctx.inject` waits for the service, because at
   * `apply()` time it may not be mounted yet and a bare `ctx.get()` would
   * silently skip the wrapper.
   */
  if (config.interceptPromptBody) {
    ctx.inject(['typertGateway'], (gatewayCtx) => {
      const gateway = gatewayCtx.typertGateway;
      if (gateway === undefined || typeof gateway.dispatchRpc !== 'function') {
        logger.warn('RPC前置拦截不可用 typertGateway.dispatchRpc 不存在，仅依赖 pre-step');
        return;
      }
      const original = gateway.dispatchRpc;
      gateway.dispatchRpc = async function patchedDispatchRpc(endpoint, payload, signal, peer) {
        if (config.bypassSanitize) return original.call(this, endpoint, payload, signal, peer);
        try {
          const outcome = interceptPayload(endpoint, payload, rules, contextFor, (line) => logger.line(line), {
            diagnose: config.diagnoseTransport,
            imageProcessing: isImageFeatureEnabled(config),
          });
          const nextPayload = outcome.handled ? outcome.payload : payload;
          return await original.call(this, endpoint, nextPayload, signal, peer);
        } catch (error) {
          logger.warn(`RPC前置拦截异常 ${error?.message ?? 'unknown'}，原样放行`);
          return original.call(this, endpoint, payload, signal, peer);
        }
      };
      gatewayCtx.effect(() => () => {
        // 卸载时还原原方法，避免 HMR 叠加多层包装。
        gateway.dispatchRpc = original;
      }, 'sensitive-guard: dispatchRpc wrapper');
      logger.info('✅RPC前置拦截已启用 包装 typertGateway.dispatchRpc，覆盖 inbox 前置清洗');
    });
  }

  // ==================== HTTP 兜底 ====================
  /**
   * 真实 HTTP 部署时的第二道防线。
   *
   * Desktop 的 Web GUI 走进程内 fetch，不触发此事件；它只在独立 HTTP 服务
   * 或远程访问时生效。保留它是因为远程场景下 RPC 包装覆盖不到。
   *
   * The second line of defence for real HTTP deployments. Desktop's Web GUI
   * uses an in-process fetch and never fires this; it matters for standalone
   * HTTP serving and remote access, where the RPC wrapper is not enough.
   */
  ctx.on('connection/request', async (request, _response, next) => {
    try {
      if (config.bypassSanitize || !config.interceptPromptBody) return next();
      const outcome = await interceptPromptBody(request, rules, contextFor, (line) => logger.line(line), {
        diagnose: config.diagnoseTransport,
      });
      if (outcome.replay !== undefined) replaceRequestBody(request, outcome.replay);
      return next();
    } catch (error) {
      logger.warn(`HTTP前置拦截异常 ${error?.message ?? 'unknown'}，原样放行`);
      return next();
    }
  });

  // ==================== 1. pre-step ====================
  ctx.on('agent/pre-step', async ({ agent, messages }, next) => {
    const decision = await next();
    const sessionId = agent?.id;
    try {
      if (config.bypassSanitize) {
        logger.warn('调试旁路已开启 跳过全部敏感检测，生产环境请关闭');
        return decision;
      }

      if (Array.isArray(messages) && messages.some((message) => message?.source?.kind === 'user')) {
        state.resetStreak(sessionId);
      }
      if (!config.maskUserMessages) return decision;
      if (decision?.kind !== 'enter' || !Array.isArray(decision.messages)) return decision;

      // 图片处理总开关 / Master switch for all image work.
      // 默认 imageProcessing=false：含图片消息在 pre-step 直通，绝不改写
      // decision/messages（任何重写都会破坏 DSH 附件引用，见 v1.7.3）；同一条
      // 消息里的文字仍由 RPC 前置层脱敏（v1.7.4）。只有开启 imageProcessing=true
      // 才继续走 OCR/二维码/涂改/压缩流水线（附件引用可能受影响）。
      // Default false: image-bearing messages pass through untouched so DSH keeps
      // their attachment handle; their text is masked later at the RPC pre-layer.
      // Only with imageProcessing=true does the image pipeline run.
      // 图片功能关闭时：含图片消息直接放行，且不打任何图片相关日志（零图片感知）。
      if (!isImageFeatureEnabled(config)) {
        const hasImage = decision.messages.some((message) => Array.isArray(message?.content)
          && message.content.some((block) => block?.type === 'image'));
        if (hasImage) return decision;
      }

      // 绕过判定优先于脱敏：命中即拦截。
      if (config.detectBypass && config.blockBypass) {
        for (const message of decision.messages) {
          if (message?.source?.kind !== 'user') continue;
          const text = userTextOf(message.content);
          const verdict = detectBypassAttempt(text);
          if (!verdict.bypass) continue;
          logger.report(
            { level: LEVELS.block, kinds: new Set([BYPASS_KIND]), hits: [{ ruleId: verdict.rule, kind: BYPASS_KIND, level: LEVELS.block }], counts: {} },
            'user_input',
            text,
          );
          logger.error(`绕过攻击尝试 rule=${verdict.rule} 已拦截，不写 session、不转发模型`);
          return { kind: 'reject' };
        }
      }

      const context = contextFor(sessionId);
      const totals = new ResultAccumulator();
      const scannedMessages = decision.messages.map((message) => {
        const { message: nextMessage, result } = scanMessage(message, context);
        totals.add(result);
        return nextMessage;
      });

      // 图片分析：OCR 文本走同一套分级规则，命中行涂改。
      // 仅在图片处理总开关开启时才执行（默认关闭，见 imageProcessing）。
      let finalMessages = scannedMessages;
      const imageEnabled = isImageFeatureEnabled(config);
      if (imageEnabled) {
        const hasImage = decision.messages.some((message) => Array.isArray(message?.content)
          && message.content.some((block) => block?.type === 'image'));
        if (hasImage && config.ocr && ocrAvailable) {
        const analysis = await analyzeImages(decision.messages, {
          config,
          logger,
          attachments: ctx.attachments,
          scanned: state.scannedFor(sessionId),
          context,
          ocrRules,
        });
        if (analysis.found.length > 0) {
          for (const line of analysis.found) totals.add(runSanitize(line.text, ocrRules, context));
          logger.warn(`OCR命中 图片内含敏感文字 ${analysis.found.length} 行`);
        }
          const applied = applyReplacements(scannedMessages, analysis.replacements);
          finalMessages = applied.messages;
          if (applied.changed) totals.changed = true;
        }
      }

      // BLOCK 与 MASK 都只做清洗，任务继续。唯一的拦截已在上面的绕过判定。
      if (totals.matched) {
        publish(totals.toResult(), 'user_input', JSON.stringify(totals.counts));
        return totals.changed ? { ...decision, messages: finalMessages } : decision;
      }

      logger.info('[user_input] level=PASS 无敏感内容');
      return decision;
    } catch (error) {
      logger.warn(`扫描异常 ${error?.message ?? 'unknown'}，已放行原决策`);
      return decision;
    }
  });

  // ==================== 2. post-execute ====================
  ctx.on('tools/post-execute', async (exec, result, next) => {
    const decision = await next();
    const sessionId = exec?.agent?.id;
    try {
      if (config.bypassSanitize) return decision;
      if (!config.maskToolResults) return decision;
      if (decision?.kind !== 'accept') return decision;

      const context = contextFor(sessionId);
      const totals = new ResultAccumulator();

      // 关键：工具结果在 waterfall 的第二个参数 `result` 里，不在 `decision` 里。
      // `next()` 返回的是下游 decision（默认 {kind:'accept'}），没有 content/value。
      // 旧实现只扫 decision，导致文件内容（明文）原样流入模型与中转。
      // The tool result is the 2nd waterfall arg, NOT the decision. Scan `result`
      // and return a decision whose content/value carries the masked text.
      let nextDecision = decision;
      if (result?.content !== undefined) {
        const scanned = sanitizeArgs(result.content, rules, context);
        totals.add(scanned);
        if (scanned.changed) nextDecision = { ...nextDecision, content: scanned.value };
      }
      if (result?.value !== undefined && result?.content === undefined && nextDecision.content === undefined) {
        const scanned = sanitizeArgs(result.value, rules, context);
        totals.add(scanned);
        if (scanned.changed) nextDecision = { ...nextDecision, value: scanned.value };
      }

      if (!totals.matched) return decision;
      publish(totals.toResult(), 'tool_result', JSON.stringify(totals.counts));
      logger.info(`工具结果已前置脱敏 level=${totals.level}，明文未进入模型与中转`);
      return totals.changed ? nextDecision : decision;
    } catch (error) {
      logger.warn(`扫描异常 ${error?.message ?? 'unknown'}，已放行工具结果`);
      return decision;
    }
  });

  // ==================== 3. llm/stream ====================
  ctx.on('llm/stream', (options, next) => {
    const sessionId = options?.sessionId;
    try {
      if (config.bypassSanitize) {
        logger.warn('调试旁路已开启 跳过全部敏感检测');
        return next();
      }

      if (config.detectBypass && sessionId === undefined) {
        logger.warn('旁路风险 检测到无会话归属的直连请求，仍执行扫描');
      }

      if (config.auditRequests) {
        const verdict = auditRequest(options, rules, contextFor(sessionId));
        if (verdict.level !== LEVELS.pass) {
          // 请求体已深冻结，插件无法改写；清洗发生在 pre-step 与 RPC 层。
          // A loop-built request is deep-frozen; cleaning happens earlier.
          publish({ ...verdict, level: verdict.level }, 'request_audit', JSON.stringify(verdict.counts));
          logger.warn('请求侧残余 请求体已冻结，未改写，仅告警');
        }
        if (isImageFeatureEnabled(config) && verdict.images > config.maxImagesPerTurn) {
          logger.warn(`放行-图片超限 本轮 ${verdict.images} 张，上限 ${config.maxImagesPerTurn}`);
        }
      }

      const downstream = next();
      if (!config.maskResponses) return downstream;

      return maskResponseStream(
        downstream,
        rules,
        contextFor(sessionId),
        (result) => publish(result, 'model_output', JSON.stringify(result.counts)),
      );
    } catch (error) {
      logger.warn(`扫描异常 ${error?.message ?? 'unknown'}，已放行原请求`);
      return next();
    }
  });

  // ==================== 4. 子代理回传 ====================
  ctx.on('subagent/end', (info) => {
    try {
      if (config.bypassSanitize) return;
      if (!config.maskSubagentReturns) return;
      const sessionId = info?.sessionId ?? info?.agent?.id;
      const text = typeof info?.result === 'string' ? info.result : undefined;
      if (typeof text !== 'string') return;
      const result = runSanitize(text, rules, contextFor(sessionId));
      if (result.level !== LEVELS.pass) publish(result, 'subagent_return', text);
    } catch {
      // 回传扫描失败不得影响子代理结果。
    }
  });

  // ==================== 5. 可逆还原命令 ====================
  // 对齐 dsh-mask：/sensitive_restore <占位符...> 把本会话的占位符还原为原文，
  // 原文写入本机 0600 文件，命令结果只回文件路径（明文绝不进会话日志/模型）。
  if (config.reversible) {
    ctx.inject(['commands'], (cmdCtx) => {
      const commands = cmdCtx.commands;
      if (commands === undefined || typeof commands.register !== 'function') return;
      const dispose = commands.register({
        name: 'sensitive_restore',
        description: '把脱敏占位符还原为本会话的真实值，写入本机 0600 文件，只返回路径。用法：/sensitive_restore {{PHONE_NO}} {{EMAIL_ADDR}}',
        input: { hint: '[{{PHONE_NO}} {{EMAIL_ADDR}} ...]' },
        recordInput: false,
        async handler(invocation) {
          const agent = invocation?.agent;
          const sessionId = agent?.session?.id ?? agent?.id ?? 'default';
          const raw = invocation?.rawInput ?? '';
          const placeholders = [...raw.matchAll(/\{\{[A-Z_]+\d*\}\}/g)].map((m) => m[0]);
          const entry = sessionContexts.get(sessionId) ?? contextFor(sessionId);
          const store = entry.restoreStore;
          if (store === undefined) {
            return { kind: 'error', text: 'sensitive_restore: 可逆脱敏未启用' };
          }
          if (placeholders.length === 0) {
            return { kind: 'error', text: 'sensitive_restore: 用法 /sensitive_restore {{PHONE_NO}} —— 传入要还原的占位符' };
          }
          const restored = store.restore(placeholders);
          const found = Object.keys(restored);
          if (found.length === 0) {
            return { kind: 'success', text: 'sensitive_restore: 本会话没有这些占位符的映射，未还原任何内容。' };
          }
          const lines = found.map((p) => `${p} = ${restored[p]}`);
          const file = writeRestoreFile(lines.join('\n'), sessionId);
          return {
            kind: 'success',
            text: `sensitive_restore: 已还原 ${found.length} 个占位符。\n明文在文件(0600): ${file}\n（明文不在命令结果里，也不进会话日志；用 read 工具打开该文件获取。）`,
          };
        },
      });
      cmdCtx.effect(() => () => { try { dispose?.(); } catch {} }, 'sensitive-guard: restore command');
      logger.info('✅ 可逆还原命令已注册 /sensitive_restore');
    });
  }

  // ==================== 生命周期 ====================
  ctx.on('agent/created', ({ agent }) => {
    try {
      if (agent?.id === undefined) return;
      state.whitelistFor(agent.id);
    } catch {
      // 忽略。
    }
  });

  /**
   * 会话销毁时释放状态。
   *
   * 没有这一步，长跑的 Host 会为每个打开过的会话永久保留注册表与计数。
   * 这是一处真实的内存泄漏，之前的版本没有处理。
   *
   * Without this, a long-running Host keeps a registry and counters for every
   * session it ever opened. That was a real leak in earlier versions.
   */
  ctx.on('session/disposed', (session) => {
    try {
      if (session?.id !== undefined) {
        state.forget(session.id);
        // 释放该会话的 registry + restoreStore。此前只清 state，sessionContexts
        // 从不回收，长跑 Host 会为每个打开过的会话永久保留占位符注册表与还原表
        // （本机实测已积 144 个会话未释放）。这是崩溃日志指向的内存增长点之一。
        const entry = sessionContexts.get(session.id);
        if (entry !== undefined) {
          try { entry.restoreStore?.flush?.(); } catch { /* 落盘失败不影响清理 */ }
          sessionContexts.delete(session.id);
        }
      }
    } catch {
      // 忽略。
    }
  });
}

export default apply;
