'use strict';

const { DEFAULT_POLICY, evaluatePolicy, normalizeText, expandObfuscatedText, scanToolMetadata } = require('./policy');
const { AuditChain, generateEd25519Keypair, GENESIS_HASH } = require('./receipts');
const { RelicFirewall } = require('./firewall');
const { startMcpStdioServer } = require('./mcp_server');
const { startTransparentMcpWrapper } = require('./mcp_wrapper');
const { startUiServer } = require('./ui_server');
const { runWithGitRollback } = require('./git_rollback');
const { estimateTokens, detectLanguage, foldBraceCode, foldPythonCode, foldJsonPayload, foldContent } = require('./context_fold');
const { FOLD_RULE_VERSION, FoldRefStore, foldContentWithRefs, verifyFoldEquivalence } = require('./fold_ref');
const { classifyExecutionSink, canonicalizePath, TaintRegistry } = require('./taint_gate');
const { signPolicyFile, verifyPolicyFile } = require('./policy_sig');
const { parseShellCommand, evaluateShellCommand } = require('./shell_ast');
const { generateAuditReport } = require('./report_export');

module.exports = {
  DEFAULT_POLICY,
  evaluatePolicy,
  normalizeText,
  expandObfuscatedText,
  scanToolMetadata,
  AuditChain,
  generateEd25519Keypair,
  GENESIS_HASH,
  RelicFirewall,
  startMcpStdioServer,
  startTransparentMcpWrapper,
  startUiServer,
  runWithGitRollback,
  estimateTokens,
  detectLanguage,
  foldBraceCode,
  foldPythonCode,
  foldJsonPayload,
  foldContent,
  FOLD_RULE_VERSION,
  FoldRefStore,
  foldContentWithRefs,
  verifyFoldEquivalence,
  classifyExecutionSink,
  canonicalizePath,
  TaintRegistry,
  signPolicyFile,
  verifyPolicyFile,
  parseShellCommand,
  evaluateShellCommand,
  generateAuditReport
};
