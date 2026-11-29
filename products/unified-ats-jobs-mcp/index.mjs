#!/usr/bin/env node

/**
 * Entrypoint & Barrel Export for RevClamp TalentPulse - Unified 5-in-1 B2B ATS Job & Hiring Signal Feed (`index.mjs`)
 */

import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  ALLOWED_ATS_API_HOSTS,
  WORKDAY_CXS_HOST_RE,
  LIVE_SECRET_GUARD_RE,
  containsLiveSecretToken,
  isAllowedAtsApiHost,
  verifyEgressUrlSsrfSafe,
  assertAllowedAtsEgress,
  createEphemeralHttpsAgent,
  executePinnedHttpsRequest,
} from './src/egress_guard.mjs';

import {
  SUPPORTED_ATS_PROVIDERS,
  CANONICAL_JOB_ID_RE,
  JOB_ID_RE,
  ISO_COUNTRY_RE,
  MAX_ATS_RESPONSE_BYTES,
  MAX_RPC_RESPONSE_BYTES,
  DEFAULT_RUN_DEADLINE_MS,
  COMPOSITE_CURSOR_PREFIX,
  MAX_CURSOR_LENGTH,
  MAX_QUERY_LENGTH,
  MAX_EXCERPT_CHARS,
  MAX_TECH_KEYWORDS,
  KNOWN_COMPANY_ATS_DIRECTORY,
  CURATED_COMPANY_ATS_DIRECTORY,
  validateBoundedIntegerParam,
  computePaginationScopeHash,
  encodeCompositeCursor,
  decodePaginationCursor,
  computeRewoundCursorForDeliveredPrefix,
  parseAtsTargetFromInput,
  parseCareerBoardUrl,
  verifyAtsResponseSchemaCanary,
  executeAtsJsonRequest,
  executeAtsHttpJsonRequest,
  sanitizeUntrustedJobText,
  decodeHtmlEntitiesAndStripTags,
  buildUntrustedJobContent,
  sanitizeUntrustedJobExcerpt,
  extractTechStackKeywords,
  extractJobCompensation,
  inferCountryIso2,
  inferWorkplaceType,
  classifyWorkplaceType,
  inferSeniorityLevel,
  classifySeniorityLevel,
  normalizePostedTimestamp,
  normalizeAtsJobRecord,
  normalizeTalentPulseInputAliases,
  resolveCompanyAtsBoard,
  resolveAtsBoardTarget,
  fetchUnifiedAtsJobPostings,
  searchAtsJobPostings,
  getAtsJobPostingDetail,
} from './src/ats_client.mjs';

import {
  ACTOR_PRICING_CONTRACT,
  computeChunkIdempotencyKey,
  computeRunEconomicsTelemetry,
  resolveSafeApifyApiBaseUrl,
  createApifyPlatformHooks,
  loadApifyActorInput,
  runUnifiedAtsJobsActor,
  scrapeUnifiedAtsJobsBoard,
} from './src/apify_actor.mjs';

import {
  MCP_MAX_ENVELOPE_BYTES,
  MCP_MAX_ITEMS_LIMIT,
  MCP_MAX_REQ_ID_BYTES,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  ENCODED_BRAND_ICON_DATA_URI,
  MCP_SERVER_INFO,
  MCP_TOOLS_MANIFEST,
  sliceUtf8Safe,
  truncateMcpResponseEnvelope,
  validateMcpToolArguments,
  handleMcpJsonRpcRequest,
} from './src/mcp_server.mjs';

import {
  PLAYGROUND_CSP_HEADER,
  MAX_PLAYGROUND_BODY_BYTES,
  PLAYGROUND_REQUEST_TIMEOUT_MS,
  PLAYGROUND_HEADERS_TIMEOUT_MS,
  MAX_INFLIGHT,
  createTalentPulsePreviewServer,
} from './src/web_preview_server.mjs';

export const MAX_STDIO_LINE_BYTES = 262144;

export {
  ALLOWED_ATS_API_HOSTS,
  WORKDAY_CXS_HOST_RE,
  LIVE_SECRET_GUARD_RE,
  containsLiveSecretToken,
  isAllowedAtsApiHost,
  verifyEgressUrlSsrfSafe,
  assertAllowedAtsEgress,
  createEphemeralHttpsAgent,
  executePinnedHttpsRequest,
  SUPPORTED_ATS_PROVIDERS,
  CANONICAL_JOB_ID_RE,
  JOB_ID_RE,
  ISO_COUNTRY_RE,
  MAX_ATS_RESPONSE_BYTES,
  MAX_RPC_RESPONSE_BYTES,
  DEFAULT_RUN_DEADLINE_MS,
  COMPOSITE_CURSOR_PREFIX,
  MAX_CURSOR_LENGTH,
  MAX_QUERY_LENGTH,
  MAX_EXCERPT_CHARS,
  MAX_TECH_KEYWORDS,
  KNOWN_COMPANY_ATS_DIRECTORY,
  CURATED_COMPANY_ATS_DIRECTORY,
  validateBoundedIntegerParam,
  computePaginationScopeHash,
  encodeCompositeCursor,
  decodePaginationCursor,
  computeRewoundCursorForDeliveredPrefix,
  parseAtsTargetFromInput,
  parseCareerBoardUrl,
  verifyAtsResponseSchemaCanary,
  executeAtsJsonRequest,
  executeAtsHttpJsonRequest,
  sanitizeUntrustedJobText,
  decodeHtmlEntitiesAndStripTags,
  buildUntrustedJobContent,
  sanitizeUntrustedJobExcerpt,
  extractTechStackKeywords,
  extractJobCompensation,
  inferCountryIso2,
  inferWorkplaceType,
  classifyWorkplaceType,
  inferSeniorityLevel,
  classifySeniorityLevel,
  normalizePostedTimestamp,
  normalizeAtsJobRecord,
  normalizeTalentPulseInputAliases,
  resolveCompanyAtsBoard,
  resolveAtsBoardTarget,
  fetchUnifiedAtsJobPostings,
  searchAtsJobPostings,
  getAtsJobPostingDetail,
  ACTOR_PRICING_CONTRACT,
  computeChunkIdempotencyKey,
  computeRunEconomicsTelemetry,
  resolveSafeApifyApiBaseUrl,
  createApifyPlatformHooks,
  loadApifyActorInput,
  runUnifiedAtsJobsActor,
  scrapeUnifiedAtsJobsBoard,
  MCP_MAX_ENVELOPE_BYTES,
  MCP_MAX_ITEMS_LIMIT,
  MCP_MAX_REQ_ID_BYTES,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  ENCODED_BRAND_ICON_DATA_URI,
  MCP_SERVER_INFO,
  MCP_TOOLS_MANIFEST,
  sliceUtf8Safe,
  truncateMcpResponseEnvelope,
  validateMcpToolArguments,
  handleMcpJsonRpcRequest,
  PLAYGROUND_CSP_HEADER,
  MAX_PLAYGROUND_BODY_BYTES,
  PLAYGROUND_REQUEST_TIMEOUT_MS,
  PLAYGROUND_HEADERS_TIMEOUT_MS,
  MAX_INFLIGHT,
  createTalentPulsePreviewServer,
};

export async function runCli(argv = process.argv.slice(2), options = {}) {
  const args = Array.isArray(argv) ? argv : [];
  const writeStdout =
    typeof options.writeStdout === 'function'
      ? options.writeStdout
      : (str) => process.stdout.write(str);
  const exitFn = typeof options.exitFn === 'function' ? options.exitFn : (code) => process.exit(code);

  if (args.includes('--list-tools')) {
    const out = {
      ok: true,
      serverInfo: MCP_SERVER_INFO,
      tools: MCP_TOOLS_MANIFEST,
    };
    writeStdout(`${JSON.stringify(out, null, 2)}\n`);
    return out;
  }

  if (args.includes('--self-test')) {
    const initRes = await handleMcpJsonRpcRequest({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-06-18' },
    });
    const listRes = await handleMcpJsonRpcRequest({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
      params: {},
    });
    const secretBlocked = containsLiveSecretToken(['sk', 'live', '1234567890abcdef'].join('_'));
    const ssrfBlocked = !assertAllowedAtsEgress('http://127.0.0.1/internal').safe;
    const ok =
      Boolean(initRes?.result?.serverInfo?.name) &&
      Array.isArray(listRes?.result?.tools) &&
      listRes.result.tools.length === 3 &&
      secretBlocked &&
      ssrfBlocked;
    const report = {
      ok,
      status: ok ? 'SELF_TEST_PASSED' : 'SELF_TEST_FAILED',
      server: MCP_SERVER_INFO.name,
      version: MCP_SERVER_INFO.version,
      toolsVerified: listRes?.result?.tools?.length || 0,
      secretGuardActive: secretBlocked,
      ssrfGuardActive: ssrfBlocked,
    };
    writeStdout(`${JSON.stringify(report, null, 2)}\n`);
    if (!options.noExit) exitFn(ok ? 0 : 1);
    return report;
  }

  const callIdx = args.indexOf('--call');
  if (callIdx !== -1) {
    const toolName = String(args[callIdx + 1] || '').trim();
    const rawJsonArgs = args[callIdx + 2] ? String(args[callIdx + 2]).trim() : '{}';
    let parsedArgs = {};
    try {
      parsedArgs = JSON.parse(rawJsonArgs);
    } catch (err) {
      const errOut = {
        ok: false,
        status: 'INVALID_INPUT',
        reason: `Invalid JSON arguments for --call ${toolName}: ${err.message}`,
      };
      writeStdout(`${JSON.stringify(errOut, null, 2)}\n`);
      if (!options.noExit) exitFn(1);
      return errOut;
    }
    const rpcRes = await handleMcpJsonRpcRequest(
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: toolName, arguments: parsedArgs },
      },
      options
    );
    const out = rpcRes?.result?.structuredContent || rpcRes;
    writeStdout(`${JSON.stringify(out, null, 2)}\n`);
    const isOk = Boolean(out?.ok !== false && !rpcRes?.error && !rpcRes?.result?.isError);
    if (!options.noExit) exitFn(isOk ? 0 : 1);
    return out;
  }

  if (args.includes('--playground') || args.includes('--web-preview')) {
    const rawPort = options.port !== undefined ? options.port : process.env.PORT;
    if (rawPort !== undefined && rawPort !== null && String(rawPort).trim() !== '') {
      const portStr = String(rawPort).trim();
      const parsedPort = /^\d+$/.test(portStr) ? Number(portStr) : NaN;
      if (typeof rawPort === 'boolean' || !Number.isInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535) {
        const errOut = {
          ok: false,
          status: 'INVALID_PORT',
          errorCode: 'INVALID_PORT',
          reason: `INVALID_PORT: Preview server port must be an integer between 0 and 65535 (got ${JSON.stringify(rawPort)})`,
        };
        writeStdout(`${JSON.stringify(errOut, null, 2)}\n`);
        if (!options.noExit) exitFn(1);
        return errOut;
      }
    }
    const srv = await createTalentPulsePreviewServer({
      port:
        rawPort !== undefined && rawPort !== null && String(rawPort).trim() !== ''
          ? Number(String(rawPort).trim())
          : 4411,
    });
    writeStdout(`RevClamp TalentPulse Web Playground listening on ${srv.url}\n`);
    return srv;
  }

  if (args.includes('--mcp-stdio') || args.includes('--stdio')) {
    const stdinStream = options.stdin || process.stdin;
    const maxLineBytes =
      Number.isInteger(options.maxStdioLineBytes) && options.maxStdioLineBytes > 0
        ? options.maxStdioLineBytes
        : MAX_STDIO_LINE_BYTES;

    const handleLineBuffer = async (lineBuf) => {
      const trimmed = lineBuf.toString('utf8').trim();
      if (!trimmed) {
        return;
      }
      let parsedReq;
      try {
        parsedReq = JSON.parse(trimmed);
      } catch {
        writeStdout(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Parse error' },
          })}\n`
        );
        return;
      }

      try {
        const res = await handleMcpJsonRpcRequest(parsedReq, options);
        if (res !== null && res !== undefined) {
          writeStdout(`${JSON.stringify(res)}\n`);
        }
      } catch (err) {
        const hasId =
          parsedReq &&
          typeof parsedReq === 'object' &&
          !Array.isArray(parsedReq) &&
          Object.prototype.hasOwnProperty.call(parsedReq, 'id') &&
          parsedReq.id !== undefined;
        if (hasId) {
          const validEchoId =
            typeof parsedReq.id === 'string' ||
            (typeof parsedReq.id === 'number' && Number.isFinite(parsedReq.id))
              ? parsedReq.id
              : null;
          writeStdout(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: validEchoId,
              error: { code: -32603, message: `Internal error: ${err?.message || String(err)}` },
            })}\n`
          );
        }
      }
    };

    let lineChunks = [];
    let lineBytes = 0;
    let discardingOversizedLine = false;

    for await (const rawChunk of stdinStream) {
      const buf = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(String(rawChunk), 'utf8');
      let offset = 0;
      while (offset < buf.length) {
        const nlIdx = buf.indexOf(0x0a, offset);
        const sliceEnd = nlIdx === -1 ? buf.length : nlIdx;
        const segment = buf.subarray(offset, sliceEnd);

        if (!discardingOversizedLine) {
          if (lineBytes + segment.length > maxLineBytes) {
            discardingOversizedLine = true;
            lineChunks = [];
            lineBytes = 0;
          } else if (segment.length > 0) {
            lineChunks.push(segment);
            lineBytes += segment.length;
          }
        }

        if (nlIdx === -1) {
          break;
        }

        offset = nlIdx + 1;
        if (discardingOversizedLine) {
          discardingOversizedLine = false;
          writeStdout(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: {
                code: -32600,
                message: `Invalid Request: stdio frame exceeds ${maxLineBytes} byte limit`,
              },
            })}\n`
          );
        } else {
          const fullLine = lineChunks.length === 1 ? lineChunks[0] : Buffer.concat(lineChunks, lineBytes);
          lineChunks = [];
          lineBytes = 0;
          await handleLineBuffer(fullLine);
        }
      }
    }

    if (discardingOversizedLine) {
      writeStdout(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32600,
            message: `Invalid Request: stdio frame exceeds ${maxLineBytes} byte limit`,
          },
        })}\n`
      );
    } else if (lineBytes > 0) {
      const fullLine = lineChunks.length === 1 ? lineChunks[0] : Buffer.concat(lineChunks, lineBytes);
      await handleLineBuffer(fullLine);
    }
    return null;
  }

  const inputObj = await loadApifyActorInput(args, process.env);
  const platformHooks = createApifyPlatformHooks(process.env);
  const res = await runUnifiedAtsJobsActor(inputObj, platformHooks);
  process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  process.exit(res.ok ? 0 : 1);
}

function isExecutedAsMainModule(metaUrl) {
  if (!process.argv[1]) return false;
  try {
    const entryPath = fs.realpathSync(process.argv[1]);
    const selfPath = fs.realpathSync(fileURLToPath(metaUrl));
    return entryPath === selfPath;
  } catch {
    return false;
  }
}

if (isExecutedAsMainModule(import.meta.url)) {
  runCli().catch((err) => {
    process.stderr.write(
      `Fatal error in RevClamp TalentPulse CLI: ${err?.message || String(err)}\n`
    );
    process.exit(1);
  });
}
