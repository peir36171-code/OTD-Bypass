// @ts-nocheck -- Node test-runner types are outside the browser tsconfig.
import assert from 'node:assert/strict';
import test from 'node:test';

import { classifyLaunchErrorTestingSnapshot } from './testBarrier.js';
import {
  canAcceptUncertainLaunchSnapshot,
  canCancelLateLaunchWithoutRunId,
  captureDaemonEventContextTokens,
  classifyDetachedLaunchSnapshot,
  classifyHardInvalidatedLaunchSnapshot,
  classifyLaunchResultsOwnership,
  classifyUncertainLaunchSnapshot,
  exactKnownStrategyCompositionMatch,
  hasAmbiguousHardLaunchCandidate,
  hasOwnOrIndistinguishableLaunchResults,
  hasStrictLaunchSnapshotOwnershipProof,
  hasUnprocessedDaemonEventForRunId,
  hasUnprocessedHardLaunchInvalidation,
  hasUnprocessedLaunchCancellation,
  isDeferredEntryBlockedByLaunchEvidence,
  isInvalidLaunchResponseError,
  knownStrategyCompositionIds,
  launchErrorMismatchCancelRunId,
  launchInvokeOutcomeFlags,
  markTargetedCancelSettled,
  MAX_RECEIVED_RESULT_DESCRIPTORS,
  MAX_UNPROCESSED_DAEMON_EVIDENCE,
  noteLaunchResultsReceivedDescriptor,
  pruneTargetedCancelAttempts,
  pruneUnprocessedDaemonEvidence,
  removeDaemonEvidenceAfter,
  selectCancelledSnapshotComposition,
  shouldClearTestingAfterLaunchClosure,
  shouldPreserveTestingOnRulesChange,
} from './targetedCancel.js';

const snapshotProof = {
  snapshotTesting: true,
  freshSnapshot: true,
  contextLinked: true,
  independentRunId: null,
  snapshotRunId: 8,
  launchCompositionIds: ['a'],
  snapshotCompositionIds: ['a'],
  ownOrIndistinguishableResultsReceived: false,
  newerTestActive: false,
  snapshotInvalidated: false,
  knownForeignRunIds: [],
};

test('settled targeted cancel resets timeout streak and keeps later cooldown', () => {
  const attempt = { startedAt: 0, nextAllowedAt: 100, settled: false, timeoutStreak: 3 };
  markTargetedCancelSettled(attempt, 50, 5_000);
  assert.deepEqual(attempt, { startedAt: 0, nextAllowedAt: 100, settled: true, timeoutStreak: 0 });
  const expired = { startedAt: 0, nextAllowedAt: 10, settled: false, timeoutStreak: 2 };
  markTargetedCancelSettled(expired, 20, 5_000);
  assert.equal(expired.nextAllowedAt, 5_020);
});

test('targeted cancel attempts are pruned without dropping the protected key', () => {
  const attempts = new Map([
    [1, { startedAt: 1, nextAllowedAt: 0, settled: true, timeoutStreak: 0 }],
    [2, { startedAt: 2, nextAllowedAt: 9_999, settled: false, timeoutStreak: 1 }],
    [3, { startedAt: 3, nextAllowedAt: 9_999, settled: false, timeoutStreak: 0 }],
  ]);
  pruneTargetedCancelAttempts(attempts, 10_000, 1_000, 2, 2);
  assert.deepEqual([...attempts.keys()], [2, 3]);
  const bounded = new Map([1, 2, 3].map((id) => [id, { startedAt: id, nextAllowedAt: 0, settled: false, timeoutStreak: 0 }]));
  pruneTargetedCancelAttempts(bounded, 10, 1_000, 2, 1);
  assert.deepEqual([...bounded.keys()], [1, 3]);
});

test('launch results ownership needs an independent id or known foreign proof', () => {
  assert.equal(classifyLaunchResultsOwnership({ entryRunId: 7, independentRunId: 7 }), 'own');
  assert.equal(classifyLaunchResultsOwnership({ entryRunId: 8, independentRunId: 7 }), 'foreign');
  assert.equal(classifyLaunchResultsOwnership({ entryRunId: 8, knownForeignRunIds: [8] }), 'foreign');
  assert.equal(classifyLaunchResultsOwnership({ entryRunId: 8, entrySelectedStrategyIds: ['b'], launchCompositionIds: ['a'] }), 'foreign');
  assert.equal(classifyLaunchResultsOwnership({ entryRunId: 8, entrySelectedStrategyIds: ['a'], launchCompositionIds: ['a'] }), 'indistinguishable');
  assert.equal(classifyLaunchResultsOwnership({ entryRunId: null, launchCompositionIds: ['a'] }), 'indistinguishable');
});

test('results received before launch do not block ownership proof', () => {
  const input = { launchReceiptSeq: 5, independentRunId: null, launchCompositionIds: ['a'] };
  assert.equal(hasOwnOrIndistinguishableLaunchResults([{ testRunId: 8, selectedStrategyIds: ['a'], receivedSeq: 5 }], input), false);
  assert.equal(hasOwnOrIndistinguishableLaunchResults([{ testRunId: 8, selectedStrategyIds: ['b'], receivedSeq: 6 }], input), false);
  assert.equal(hasOwnOrIndistinguishableLaunchResults([{ testRunId: 8, selectedStrategyIds: ['a'], receivedSeq: 6 }], input), true);
  assert.equal(hasOwnOrIndistinguishableLaunchResults([null, undefined], input), false);
});

test('received result descriptors deduplicate by receipt sequence', () => {
  const context = { resultsReceiptSeqAtLaunch: 5, receivedResults: [], independentTestRunId: null, launchCompositionIds: ['a'] };
  assert.equal(noteLaunchResultsReceivedDescriptor([context], { testRunId: 8, selectedStrategyIds: ['a'], receivedSeq: 5 }), 0);
  assert.equal(noteLaunchResultsReceivedDescriptor([context], { testRunId: 8, selectedStrategyIds: ['a'], receivedSeq: 6 }), 1);
  assert.equal(noteLaunchResultsReceivedDescriptor([context], { testRunId: 8, selectedStrategyIds: ['a'], receivedSeq: 6 }), 0);
  assert.equal(context.receivedResults.length, 1);
});

test('unprocessed daemon evidence stays scoped to its contexts and run', () => {
  const cancellation = [{ testRunId: 9, selectedStrategyIds: ['a'], contextTokens: new Set([1]) }];
  assert.equal(hasUnprocessedLaunchCancellation(cancellation, { contextToken: 1, launchCompositionIds: ['a'] }), true);
  assert.equal(hasUnprocessedLaunchCancellation(cancellation, { contextToken: 2, launchCompositionIds: ['a'] }), false);
  assert.equal(hasUnprocessedLaunchCancellation(cancellation, { contextToken: 1, launchCompositionIds: ['b'] }), false);
  assert.equal(hasUnprocessedDaemonEventForRunId([{ kind: 'cancelled', testRunId: 9 }], 9), true);
  assert.equal(hasUnprocessedDaemonEventForRunId([{ kind: 'status', testRunId: 9 }], 9), false);
  assert.equal(hasUnprocessedDaemonEventForRunId([{ kind: 'results', testRunId: 9 }], null), false);
  const hard = [{ reason: 'rules', contextTokens: [1] }];
  assert.equal(hasUnprocessedHardLaunchInvalidation(hard, 1, 'rules'), true);
  assert.equal(hasUnprocessedHardLaunchInvalidation(hard, 1, 'anticheat'), false);
  assert.equal(hasUnprocessedHardLaunchInvalidation(hard, 2), false);
});

test('unknown composition is never a vacuous match', () => {
  assert.equal(knownStrategyCompositionIds(null, null), null);
  assert.equal(knownStrategyCompositionIds([], ['a']), null);
  assert.deepEqual(knownStrategyCompositionIds(null, ['a', 'a', 'b']), ['a', 'b']);
  assert.equal(exactKnownStrategyCompositionMatch(null, null), false);
  assert.equal(exactKnownStrategyCompositionMatch([], []), false);
  assert.equal(exactKnownStrategyCompositionMatch(['a', 'b'], ['b', 'a']), true);
  assert.equal(exactKnownStrategyCompositionMatch(['a'], ['a', 'b']), false);
});

test('strict snapshot proof rejects stale, foreign, invalidated and newer snapshots', () => {
  assert.equal(hasStrictLaunchSnapshotOwnershipProof(snapshotProof), true);
  assert.equal(hasStrictLaunchSnapshotOwnershipProof({ ...snapshotProof, independentRunId: 8, snapshotCompositionIds: ['b'] }), true);
  assert.equal(hasStrictLaunchSnapshotOwnershipProof({ ...snapshotProof, freshSnapshot: false }), false);
  assert.equal(hasStrictLaunchSnapshotOwnershipProof({ ...snapshotProof, contextLinked: false }), false);
  assert.equal(hasStrictLaunchSnapshotOwnershipProof({ ...snapshotProof, snapshotInvalidated: true }), false);
  assert.equal(hasStrictLaunchSnapshotOwnershipProof({ ...snapshotProof, knownForeignRunIds: [8] }), false);
  assert.equal(hasStrictLaunchSnapshotOwnershipProof({ ...snapshotProof, independentRunId: 7 }), false);
  assert.equal(hasStrictLaunchSnapshotOwnershipProof({ ...snapshotProof, newerTestActive: true }), false);
  assert.equal(hasStrictLaunchSnapshotOwnershipProof({ ...snapshotProof, ownOrIndistinguishableResultsReceived: true }), false);
  assert.equal(hasStrictLaunchSnapshotOwnershipProof({ ...snapshotProof, launchCompositionIds: null }), false);
});

test('late cancel without run id needs accepted launch and strict fresh proof', () => {
  const base = {
    startedRunId: null,
    independentRunId: null,
    contextRunId: null,
    snapshotRunId: 8,
    launchAccepted: true,
    invokeSettled: true,
    freshSnapshotAfterLaunchResponse: true,
    snapshotTesting: true,
    launchCompositionIds: ['a'],
    snapshotCompositionIds: ['a'],
    snapshotInvalidated: false,
    newerTestActive: false,
    ownOrIndistinguishableResultsReceived: false,
    launchTokenIsActive: true,
    activeSnapshotBelongsToContext: true,
    currentContextIsContext: false,
    knownForeignRunIds: [],
  };
  assert.equal(canCancelLateLaunchWithoutRunId(base), true);
  assert.equal(canCancelLateLaunchWithoutRunId({ ...base, launchAccepted: false }), false);
  assert.equal(canCancelLateLaunchWithoutRunId({ ...base, invokeSettled: false }), false);
  assert.equal(canCancelLateLaunchWithoutRunId({ ...base, launchCompositionIds: null }), false);
  assert.equal(canCancelLateLaunchWithoutRunId({ ...base, ownOrIndistinguishableResultsReceived: true }), false);
  assert.equal(canCancelLateLaunchWithoutRunId({ ...base, newerTestActive: true }), false);
  assert.equal(canCancelLateLaunchWithoutRunId({ ...base, contextRunId: 8, snapshotRunId: null }), false);
  assert.equal(canCancelLateLaunchWithoutRunId({ ...base, activeSnapshotBelongsToContext: false }), false);
});

test('ambiguous hard candidate blocks binding snapshot to newer context', () => {
  const candidate = {
    token: 1,
    resolved: false,
    invokeSettled: false,
    hardInvalidated: true,
    independentRunId: null,
    launchCompositionIds: ['a'],
    ownOrIndistinguishableResultsReceived: false,
  };
  const input = { contextToken: 2, independentRunId: null, snapshotRunId: 8, snapshotCompositionIds: ['a'] };
  assert.equal(hasAmbiguousHardLaunchCandidate([candidate], input), true);
  assert.equal(hasAmbiguousHardLaunchCandidate([candidate], { ...input, snapshotCompositionIds: ['b'] }), false);
  assert.equal(hasAmbiguousHardLaunchCandidate([{ ...candidate, ownOrIndistinguishableResultsReceived: true }], input), false);
  assert.equal(hasAmbiguousHardLaunchCandidate([{ ...candidate, invokeSettled: true }], input), false);
  assert.equal(hasAmbiguousHardLaunchCandidate([candidate], { ...input, independentRunId: 8 }), false);
  assert.equal(hasAmbiguousHardLaunchCandidate([{ ...candidate, independentRunId: 7 }], input), false);
  assert.equal(hasAmbiguousHardLaunchCandidate([{ ...candidate, independentRunId: 8, launchCompositionIds: ['b'] }], input), true);
});

test('uncertain monitor never cancels or accepts on timeout alone', () => {
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: false }), 'accept');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: true }), 'cancel-snapshot');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: true, independentRunId: 7 }), 'cancel-independent');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: true, independentRunId: 7, ownOrIndistinguishableResultsReceived: true, unprocessedOwnOrIndistinguishableResultsReceived: true }), 'wait');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: true, independentRunId: 7, ownOrIndistinguishableResultsReceived: true, unprocessedOwnOrIndistinguishableResultsReceived: false }), 'cancel-independent');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: true, launchCompositionIds: null }), 'wait');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: true, snapshotCompositionIds: ['b'] }), 'wait');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: true, ownOrIndistinguishableResultsReceived: true }), 'wait');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: false, ownOrIndistinguishableResultsReceived: true }), 'wait');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: false, newerTestActive: true }), 'wait');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: false, freshSnapshot: false }), 'wait');
});

test('detached late success keeps foreign testing external', () => {
  const base = { ...snapshotProof, snapshotConfirmed: true, startedRunId: null };
  assert.equal(classifyDetachedLaunchSnapshot(base), 'accept');
  assert.equal(classifyDetachedLaunchSnapshot({ ...base, snapshotCompositionIds: ['b'] }), 'keep-external');
  assert.equal(classifyDetachedLaunchSnapshot({ ...base, launchCompositionIds: null }), 'uncertain');
  assert.equal(classifyDetachedLaunchSnapshot({ ...base, ownOrIndistinguishableResultsReceived: true }), 'keep-external');
  assert.equal(classifyDetachedLaunchSnapshot({ ...base, newerTestActive: true }), 'keep-external');
  assert.equal(classifyDetachedLaunchSnapshot({ ...base, startedRunId: 7, independentRunId: 7 }), 'keep-external');
  assert.equal(classifyDetachedLaunchSnapshot({ ...base, snapshotTesting: false }), 'not-testing');
  assert.equal(classifyDetachedLaunchSnapshot({ ...base, snapshotConfirmed: false }), 'uncertain');
});

test('invoke timeout ends only the UI wait, mismatch cancels only own id', () => {
  assert.deepEqual(launchInvokeOutcomeFlags('timeout'), { invokeWaitEnded: true, invokeSettled: false });
  assert.deepEqual(launchInvokeOutcomeFlags('error'), { invokeWaitEnded: true, invokeSettled: true });
  assert.deepEqual(launchInvokeOutcomeFlags('success'), { invokeWaitEnded: true, invokeSettled: true });
  assert.equal(launchErrorMismatchCancelRunId({ statusRunId: 8, independentRunId: null }), null);
  assert.equal(launchErrorMismatchCancelRunId({ statusRunId: 8, independentRunId: 7 }), 7);
  assert.equal(launchErrorMismatchCancelRunId({ statusRunId: 8, independentRunId: 8 }), null);
  assert.equal(isInvalidLaunchResponseError('Служба не подтвердила запуск теста'), true);
  assert.equal(isInvalidLaunchResponseError('Некорректный ответ службы'), true);
  assert.equal(isInvalidLaunchResponseError('already running'), false);
  assert.equal(classifyLaunchErrorTestingSnapshot({ statusRunId: 8, matchesLaunch: false, isInvalidatedRunId: () => false }), 'mismatch');
});

test('closing own launch does not extinguish newer, foreign or doubtful testing', () => {
  const base = { confirmedSnapshotTesting: true, confirmedSnapshotRunId: 8, closingRunId: 7 };
  assert.equal(shouldClearTestingAfterLaunchClosure(base), false);
  assert.equal(shouldClearTestingAfterLaunchClosure({ ...base, newerTestActive: true, confirmedSnapshotRunId: 7 }), false);
  assert.equal(shouldClearTestingAfterLaunchClosure({ ...base, activeSnapshotBelongsToOtherContext: true, confirmedSnapshotRunId: 7 }), false);
  assert.equal(shouldClearTestingAfterLaunchClosure({ ...base, confirmedSnapshotRunId: 7 }), true);
  assert.equal(shouldClearTestingAfterLaunchClosure({ confirmedSnapshotTesting: false }), true);
  assert.equal(shouldClearTestingAfterLaunchClosure({ confirmedSnapshotTesting: true, confirmedSnapshotRunId: null, closingRunId: null }), false);
  assert.equal(shouldClearTestingAfterLaunchClosure({ confirmedSnapshotTesting: true, confirmedSnapshotRunId: null, closingRunId: null, confirmedSnapshotBelongsToClosingContext: true, confirmedSnapshotCompositionKnownMatch: true }), true);
});

test('event scope includes resolved active launch token', () => {
  const tokens = captureDaemonEventContextTokens([{ token: 1 }], 2, 3);
  assert.deepEqual([...tokens].sort((a, b) => a - b), [1, 2, 3]);
  assert.deepEqual([...captureDaemonEventContextTokens([], null, null)], []);
});

test('cancelled composition prefers captured evidence over current snapshot', () => {
  assert.deepEqual(selectCancelledSnapshotComposition(['a'], ['b']), ['a']);
  assert.deepEqual(selectCancelledSnapshotComposition(null, ['b']), ['b']);
  assert.deepEqual(selectCancelledSnapshotComposition([], ['b']), ['b']);
  assert.equal(selectCancelledSnapshotComposition(null, null), null);
});

test('uncertain accept is blocked by newer test and ambiguous hard candidate', () => {
  const ownSnapshot = { ...snapshotProof, conflict: false, independentRunId: 8 };
  assert.equal(classifyUncertainLaunchSnapshot(ownSnapshot), 'accept');
  assert.equal(classifyUncertainLaunchSnapshot({ ...ownSnapshot, newerTestActive: true }), 'wait');
  assert.equal(classifyUncertainLaunchSnapshot({ ...ownSnapshot, ambiguousHardCandidate: true }), 'wait');
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: true, ambiguousHardCandidate: true }), 'wait');
  // Отмена независимо известного собственного id при конфликте остаётся
  // точечной и не превращается в принятие снимка.
  assert.equal(classifyUncertainLaunchSnapshot({ ...snapshotProof, conflict: true, independentRunId: 7, ambiguousHardCandidate: true }), 'cancel-independent');
});

test('accept guard rejects newer, ambiguous and other active snapshot', () => {
  const base = { strictOwnershipProof: true };
  assert.equal(canAcceptUncertainLaunchSnapshot(base), true);
  assert.equal(canAcceptUncertainLaunchSnapshot({ ...base, newerTestActive: true }), false);
  assert.equal(canAcceptUncertainLaunchSnapshot({ ...base, ambiguousHardCandidate: true }), false);
  assert.equal(canAcceptUncertainLaunchSnapshot({ ...base, activeSnapshotBelongsToOtherContext: true }), false);
  assert.equal(canAcceptUncertainLaunchSnapshot({ ...base, hardInvalidated: true }), false);
});

test('rules change preserves ambiguous testing but not invalidated cleanup', () => {
  const base = {
    snapshotTesting: true,
    snapshotRunId: 8,
    closingRunId: 7,
    provenOwnSnapshot: true,
    launchCompositionIds: ['a'],
    snapshotCompositionIds: ['a'],
  };
  assert.equal(shouldPreserveTestingOnRulesChange({ ...base, ambiguousHardCandidate: true }), true);
  assert.equal(shouldPreserveTestingOnRulesChange({ ...base, ambiguousHardCandidate: true, snapshotInvalidated: true }), false);
  assert.equal(shouldPreserveTestingOnRulesChange(base), false);
  assert.equal(shouldPreserveTestingOnRulesChange({ ...base, provenOwnSnapshot: false, snapshotCompositionIds: ['b'] }), true);
  assert.equal(shouldPreserveTestingOnRulesChange({ ...base, provenOwnSnapshot: false, snapshotRunId: null }), true);
  assert.equal(classifyHardInvalidatedLaunchSnapshot({ hardInvalidated: true, snapshotTesting: true, strictOwnershipProof: true, ambiguousHardCandidate: true }), 'preserve');
  assert.equal(classifyHardInvalidatedLaunchSnapshot({ hardInvalidated: true, snapshotTesting: true, strictOwnershipProof: true }), 'cancel');
  assert.equal(classifyHardInvalidatedLaunchSnapshot({ hardInvalidated: true, snapshotTesting: true, strictOwnershipProof: true, newerTestActive: true }), 'preserve');
  assert.equal(classifyHardInvalidatedLaunchSnapshot({ hardInvalidated: false, snapshotTesting: true }), 'normal');
});

test('deferred guard accounts for non-active pending context and terminal evidence', () => {
  const entry = { testRunId: 9, selectedStrategyIds: ['a'], receivedSeq: 10, barrierEpoch: 2 };
  const context = {
    token: 1,
    resolved: false,
    uncertain: false,
    uncertainUntil: 0,
    invokeSettled: false,
    barrierEpoch: 1,
    resultsReceiptSeqAtLaunch: 5,
    independentRunId: null,
    launchCompositionIds: ['a'],
    knownForeignRunIds: [],
  };
  assert.equal(isDeferredEntryBlockedByLaunchEvidence(entry, [context], []), true);
  assert.equal(isDeferredEntryBlockedByLaunchEvidence(entry, [{ ...context, launchCompositionIds: ['b'] }], []), false);
  assert.equal(isDeferredEntryBlockedByLaunchEvidence(entry, [], [{ kind: 'cancelled', testRunId: 9 }]), true);
  assert.equal(isDeferredEntryBlockedByLaunchEvidence({ ...entry, receivedSeq: 5 }, [context], []), false);
  assert.equal(isDeferredEntryBlockedByLaunchEvidence(entry, [{ ...context, uncertain: true, uncertainUntil: 1000 }], [], 1000), false);
});

test('received result descriptors are bounded without losing ownership block', () => {
  const foreignContext = { resultsReceiptSeqAtLaunch: 0, receivedResults: [], independentTestRunId: null, launchCompositionIds: ['a'], knownForeignRunIds: [] };
  for (let seq = 1; seq <= MAX_RECEIVED_RESULT_DESCRIPTORS + 20; seq += 1) {
    noteLaunchResultsReceivedDescriptor([foreignContext], { testRunId: seq, selectedStrategyIds: ['b'], receivedSeq: seq });
  }
  assert.equal(foreignContext.receivedResults.length, MAX_RECEIVED_RESULT_DESCRIPTORS);
  const ambiguousContext = { resultsReceiptSeqAtLaunch: 0, receivedResults: [], independentTestRunId: null, launchCompositionIds: ['a'], knownForeignRunIds: [] };
  for (let seq = 1; seq <= MAX_RECEIVED_RESULT_DESCRIPTORS + 20; seq += 1) {
    noteLaunchResultsReceivedDescriptor([ambiguousContext], { testRunId: seq, selectedStrategyIds: ['a'], receivedSeq: seq });
  }
  assert.equal(ambiguousContext.receivedResults.length, MAX_RECEIVED_RESULT_DESCRIPTORS);
  assert.equal(ambiguousContext.receivedResults.some((descriptor) => descriptor.testRunId === null), true);
});

test('unprocessed evidence pruning is safe and keeps unique terminal evidence', () => {
  const statusEvidence = Array.from({ length: MAX_UNPROCESSED_DAEMON_EVIDENCE + 20 }, () => ({ kind: 'status' }));
  assert.equal(pruneUnprocessedDaemonEvidence(statusEvidence).length, MAX_UNPROCESSED_DAEMON_EVIDENCE);
  const hardEvidence = Array.from({ length: MAX_UNPROCESSED_DAEMON_EVIDENCE + 20 }, () => ({ kind: 'hard', reason: 'rules' }));
  assert.equal(pruneUnprocessedDaemonEvidence(hardEvidence).length, MAX_UNPROCESSED_DAEMON_EVIDENCE);
  const terminalEvidence = Array.from({ length: MAX_UNPROCESSED_DAEMON_EVIDENCE + 20 }, (_, index) => ({ kind: 'results', testRunId: index + 1 }));
  // Уникальные терминальные доказательства не отбрасываются ради cap:
  // их потеря сломала бы доказательство владения.
  assert.equal(pruneUnprocessedDaemonEvidence(terminalEvidence).length, terminalEvidence.length);
});

test('daemon evidence removal waits for background completion', async () => {
  let resolveCompletion;
  const completion = new Promise((resolve) => { resolveCompletion = resolve; });
  const removed = [];
  const removal = removeDaemonEvidenceAfter({ kind: 'hard', reason: 'rules' }, completion, (evidence) => removed.push(evidence));
  await Promise.resolve();
  assert.deepEqual(removed, []);
  resolveCompletion();
  await removal;
  assert.equal(removed.length, 1);
});
