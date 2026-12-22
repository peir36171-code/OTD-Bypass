// @ts-nocheck -- Node test-runner types are outside the browser tsconfig.
import assert from "node:assert/strict";
import test from "node:test";

import {
  acknowledgeBarrierSnapshot,
  buildSupersededLaunchExcludedRunIds,
  carryDeferredAppliedRevision,
  classifyLaunchErrorTestingSnapshot,
  classifyPendingResultsForLaunchErrorMismatch,
  classifyPendingResultsForSupersededLaunch,
  classifyTestResults,
  confirmTestRun,
  createTestResultsBarrier,
  invalidateTestRun,
  isDaemonRestartSnapshot,
  isDeferredBlockedByLaunch,
  isTestRunInvalidated,
  MAX_REMEMBERED_TEST_RUN_IDS,
  raiseBarrier,
  reevaluateDeferredTestResults,
  rememberTestRunId,
  resetTestRunIdentity,
  retainCurrentDeferredTestResults,
  selectCurrentExternalDeferredTestResults,
  selectPendingResultsForSupersededLaunch,
  shouldClearTestPendingForTerminalLaunch,
  shouldResolveSupersededLaunch,
  shouldShowLaunchErrorAfterPendingAdoption,
} from "./testBarrier.js";

test("invalidated run is dropped even when it is still the active id", () => {
  const barrier = createTestResultsBarrier();
  confirmTestRun(barrier, 7);
  // Остановка известного прогона: id инвалидирован вместе с барьером, до
  // любого await, поэтому совпадение с активным id больше ничего не доказывает.
  raiseBarrier(barrier, 7);

  assert.equal(
    classifyTestResults(barrier, { runId: 7, activeRunId: 7 }),
    "drop",
  );
  // Снятие барьера подтверждённым снимком не воскрешает остановленный прогон.
  acknowledgeBarrierSnapshot(barrier);
  assert.equal(
    classifyTestResults(barrier, { runId: 7, activeRunId: null }),
    "drop",
  );
  // И снимок, снятый до остановки, не подтверждает его заново.
  assert.equal(confirmTestRun(barrier, 7), false);
});

test("active run confirmed before the barrier does not match after it", () => {
  const barrier = createTestResultsBarrier();
  confirmTestRun(barrier, 7);
  raiseBarrier(barrier); // смена правил без известного id

  assert.equal(
    classifyTestResults(barrier, { runId: 7, activeRunId: 7 }),
    "defer",
  );
  // Тот же id, подтверждённый снимком уже в новой эпохе, принимается.
  confirmTestRun(barrier, 7);
  assert.equal(
    classifyTestResults(barrier, { runId: 7, activeRunId: 7 }),
    "accept",
  );
});

test("launch started before the barrier is not pending for that launch", () => {
  const barrier = createTestResultsBarrier();
  const launchEpoch = barrier.epoch;
  raiseBarrier(barrier); // античит во время полёта команды запуска

  assert.equal(
    classifyTestResults(barrier, {
      runId: 9,
      activeRunId: null,
      launching: true,
      launchEpoch,
    }),
    "defer",
  );
});

test("launch started after the barrier may collect its early results", () => {
  const barrier = createTestResultsBarrier();
  raiseBarrier(barrier, 7);
  const launchEpoch = barrier.epoch;

  assert.equal(
    classifyTestResults(barrier, {
      runId: 9,
      activeRunId: null,
      launching: true,
      launchEpoch,
    }),
    "pending-launch",
  );
  // Но итоги инвалидированного прогона этот запуск не подбирает.
  assert.equal(
    classifyTestResults(barrier, {
      runId: 7,
      activeRunId: null,
      launching: true,
      launchEpoch,
    }),
    "drop",
  );
});

test("unknown external results survive until a confirmed snapshot", () => {
  const barrier = createTestResultsBarrier();
  raiseBarrier(barrier, 7);
  assert.equal(
    classifyTestResults(barrier, { runId: 9, activeRunId: null }),
    "defer",
  );
  const entry = { testRunId: 9, barrierEpoch: barrier.epoch };

  // Внешний тест завершился до force-refresh: снимок без теста его принимает.
  assert.equal(
    reevaluateDeferredTestResults(barrier, entry, { testing: false, testRunId: null }),
    "accept",
  );
  // Снимок testing без id ничего не различает — итог ждёт дальше.
  assert.equal(
    reevaluateDeferredTestResults(barrier, entry, { testing: true, testRunId: null }),
    "defer",
  );
  // Инвалидация после откладывания всё равно отбрасывает итог.
  invalidateTestRun(barrier, 9);
  assert.equal(
    reevaluateDeferredTestResults(barrier, entry, { testing: false, testRunId: null }),
    "drop",
  );
});

test("deferred results survive another barrier without a cutoff", () => {
  const barrier = createTestResultsBarrier();
  raiseBarrier(barrier);
  const entry = { testRunId: 9, barrierEpoch: barrier.epoch };
  raiseBarrier(barrier); // ещё один барьер до подтверждённого снимка

  assert.equal(
    reevaluateDeferredTestResults(barrier, entry, { testing: false, testRunId: null }),
    "accept",
  );
});

test("deferred results do not cross a barrier raised with a cutoff", () => {
  const barrier = createTestResultsBarrier();
  raiseBarrier(barrier);
  const entry = { testRunId: 9, barrierEpoch: barrier.epoch };
  raiseBarrier(barrier, null, true); // остановка или смена правил

  assert.equal(
    reevaluateDeferredTestResults(barrier, entry, { testing: false, testRunId: null }),
    "drop",
  );
});

test("foreign completed results are adopted as previous, not dropped", () => {
  const barrier = createTestResultsBarrier();
  // Известный чужой прогон при активном нашем не теряется в отложенных и не
  // закрывает наш: вызывающий сразу примет его как прежний.
  assert.equal(
    classifyTestResults(barrier, { runId: 9, activeRunId: 7 }),
    "adopt",
  );
  raiseBarrier(barrier, 7); // остановка нашего прогона
  assert.equal(
    classifyTestResults(barrier, { runId: 9, activeRunId: 7 }),
    "adopt",
  );
  // Но инвалидированный чужой прогон не воскресает.
  invalidateTestRun(barrier, 9);
  assert.equal(
    classifyTestResults(barrier, { runId: 9, activeRunId: 7 }),
    "drop",
  );
});

test("temporary status error does not reset invalidated identity", () => {
  const barrier = createTestResultsBarrier();
  raiseBarrier(barrier, 7);
  const before = {
    protocol_version: 14,
    app_version: "2.0.3",
    uptime_secs: 600,
  };
  // Та же служба после временной ошибки pipe: uptime вырос, версия и
  // протокол прежние — перезапуска нет, инвалидация сохраняется.
  const afterError = { ...before, uptime_secs: 630 };
  assert.equal(isDaemonRestartSnapshot(before, afterError), false);
  assert.equal(isTestRunInvalidated(barrier, 7), true);
  assert.equal(
    classifyTestResults(barrier, { runId: 7, activeRunId: null }),
    "drop",
  );
});

test("confirmed daemon restart resets run identity", () => {
  const barrier = createTestResultsBarrier();
  raiseBarrier(barrier, 7);
  const before = {
    protocol_version: 14,
    app_version: "2.0.3",
    uptime_secs: 600,
  };
  // Откат uptime, смена протокола и смена версии — подтверждённая новая жизнь.
  assert.equal(
    isDaemonRestartSnapshot(before, { ...before, uptime_secs: 5 }),
    true,
  );
  assert.equal(
    isDaemonRestartSnapshot(before, { ...before, protocol_version: 15 }),
    true,
  );
  assert.equal(
    isDaemonRestartSnapshot(before, { ...before, app_version: "2.0.4" }),
    true,
  );
  assert.equal(isDaemonRestartSnapshot(null, before), false);
  resetTestRunIdentity(barrier);
  assert.equal(isTestRunInvalidated(barrier, 7), false);
});

test("daemon_boot_id decides restart when both snapshots carry it", () => {
  const before = {
    protocol_version: 14,
    app_version: "2.0.3",
    uptime_secs: 600,
    daemon_boot_id: "boot-a",
  };
  // Другой процесс службы — перезапуск независимо от растущего uptime и тех
  // же протокола и версии.
  assert.equal(
    isDaemonRestartSnapshot(before, {
      ...before,
      uptime_secs: 900,
      daemon_boot_id: "boot-b",
    }),
    true,
  );
  // Тот же процесс — не перезапуск, даже если эвристика старой службы дала бы
  // ложный откат uptime или смену версии.
  assert.equal(
    isDaemonRestartSnapshot(before, {
      protocol_version: 15,
      app_version: "2.0.4",
      uptime_secs: 5,
      daemon_boot_id: "boot-a",
    }),
    false,
  );
  // Поля нет хотя бы в одном снимке — старая служба, работает эвристика.
  assert.equal(
    isDaemonRestartSnapshot(before, {
      protocol_version: 14,
      app_version: "2.0.3",
      uptime_secs: 5,
      daemon_boot_id: null,
    }),
    true,
  );
  assert.equal(
    isDaemonRestartSnapshot(
      { protocol_version: 14, app_version: "2.0.3", uptime_secs: 600 },
      { ...before, uptime_secs: 630 },
    ),
    false,
  );
});

test("remembered run ids are bounded without a daemon restart", () => {
  const finished = new Set();
  for (let runId = 1; runId <= MAX_REMEMBERED_TEST_RUN_IDS + 50; runId += 1) {
    rememberTestRunId(finished, runId);
  }
  assert.equal(finished.size, MAX_REMEMBERED_TEST_RUN_IDS);
  assert.equal(finished.has(1), false);
  assert.equal(finished.has(MAX_REMEMBERED_TEST_RUN_IDS + 50), true);
});

test("deferred results are released after the launch grace period", () => {
  const entry = { barrierEpoch: 3 };
  const context = {
    resolved: false,
    uncertain: true,
    uncertainUntil: 10_000,
    barrierEpoch: 2,
  };
  // Внутри grace неразрешённый запуск ещё блокирует отложенный итог.
  assert.equal(isDeferredBlockedByLaunch(entry, [context], 9_999), true);
  // После grace зависший invoke больше не держит итог навсегда: контекст
  // остаётся только для позднего ответа и точечной отмены при конфликте.
  assert.equal(isDeferredBlockedByLaunch(entry, [context], 10_000), false);
  assert.equal(
    isDeferredBlockedByLaunch(entry, [{ ...context, resolved: true }], 9_999),
    false,
  );
  assert.equal(
    isDeferredBlockedByLaunch({ barrierEpoch: 1 }, [context], 9_999),
    false,
  );
  // После grace отложенный итог не только разблокирован, но и принимается по
  // подтверждённому снимку без теста.
  const barrier = createTestResultsBarrier();
  const deferred = { testRunId: 9, barrierEpoch: 3 };
  assert.equal(isDeferredBlockedByLaunch(deferred, [context], 10_000), false);
  assert.equal(
    reevaluateDeferredTestResults(barrier, deferred, {
      testing: false,
      testRunId: null,
    }),
    "accept",
  );
});

test("unmarked results belong to a launch only if it started after the barrier", () => {
  const barrier = createTestResultsBarrier();
  const launchEpoch = barrier.epoch;
  raiseBarrier(barrier);

  assert.equal(
    classifyTestResults(barrier, {
      runId: null,
      activeRunId: null,
      launching: true,
      launchEpoch,
    }),
    "drop",
  );
  assert.equal(
    classifyTestResults(barrier, {
      runId: null,
      activeRunId: null,
      launching: true,
      launchEpoch: barrier.epoch,
    }),
    "pending-launch",
  );
});

test("deferred revision is carried over a neighbouring accepted result", () => {
  const blocked = { testRunId: 9, appliedRevision: 4 };
  const stale = { testRunId: 10, appliedRevision: 3 };
  // Уже устаревшая запись при переоценке удаляется, а не остаётся навсегда.
  assert.deepEqual(retainCurrentDeferredTestResults([blocked, stale], 4), [
    blocked,
  ]);
  // Соседний итог принят и ревизия выросла: временно заблокированный итог
  // переносится через это принятие и не отбрасывается на следующем снимке.
  carryDeferredAppliedRevision([blocked], 4, 5);
  assert.equal(blocked.appliedRevision, 5);
  // Повторный перенос от старой ревизии запись уже не трогает.
  carryDeferredAppliedRevision([blocked], 4, 6);
  assert.equal(blocked.appliedRevision, 5);
});

test("adopting pending results does not make a current deferred result stale", () => {
  // Сценарий handleStartedLaunch: deferred R2 актуален при ревизии N, а
  // pending R1 принимается раньше фильтрации externalDeferred и поднимает
  // ревизию до N + 1. Перенос через это принятие сохраняет R2 актуальным,
  // а уже устаревшая запись по-прежнему отсекается.
  const deferred = { testRunId: 2, appliedRevision: 7 };
  const stale = { testRunId: 3, appliedRevision: 6 };
  const revisionBeforeAdoption = 7;
  const appliedRevision = revisionBeforeAdoption + 1;
  carryDeferredAppliedRevision(
    [deferred, stale],
    revisionBeforeAdoption,
    appliedRevision,
  );
  assert.deepEqual(
    retainCurrentDeferredTestResults([deferred, stale], appliedRevision),
    [deferred],
  );
});

test("current external deferred results are selected before pending own results", () => {
  const entries = [
    { testRunId: 1, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 2, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 3, barrierEpoch: 5, appliedRevision: 6 },
    { testRunId: 4, barrierEpoch: 4, appliedRevision: 7 },
    { testRunId: 5, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 6, barrierEpoch: 6, appliedRevision: 7 },
  ];
  // R1 — собственный pending-прогон, R2 и R6 — актуальные внешние deferred.
  // R3 уже устарел по ревизии, R4 относится к старым правилам ниже отсечки,
  // R5 инвалидирован или завершён: перед применением R1 принимаются только
  // R2 и R6, в исходном порядке.
  const selected = selectCurrentExternalDeferredTestResults(entries, {
    excludedRunIds: [1],
    appliedRevision: 7,
    deferredCutoffEpoch: 5,
    isInvalidatedRunId: (runId) => runId === 5,
  });
  assert.deepEqual(
    selected.map((entry) => entry.testRunId),
    [2, 6],
  );
});

test("current external deferred selection excludes null, finished and several own ids", () => {
  const finishedRunIds = new Set([5]);
  const invalidatedRunIds = new Set([6]);
  const entries = [
    { testRunId: null, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 1, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 2, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 3, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 4, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 5, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 6, barrierEpoch: 5, appliedRevision: 7 },
    { testRunId: 7, barrierEpoch: 5, appliedRevision: 7 },
  ];
  // Несколько собственных id исключаются одновременно. Завершённый и
  // инвалидированный прогоны — разные источники исключения в store, хотя
  // селектор получает их одним предикатом.
  const selected = selectCurrentExternalDeferredTestResults(entries, {
    excludedRunIds: [1, 2, 3, null],
    appliedRevision: 7,
    deferredCutoffEpoch: 5,
    isInvalidatedRunId: (runId) =>
      finishedRunIds.has(runId) || invalidatedRunIds.has(runId),
  });
  assert.deepEqual(
    selected.map((entry) => entry.testRunId),
    [4, 7],
  );
  // Null не становится внешним deferred даже без явного исключения null:
  // принадлежность такого итога снимком статуса не переоценить.
  assert.deepEqual(
    selectCurrentExternalDeferredTestResults(
      [{ testRunId: null, barrierEpoch: 5, appliedRevision: 7 }],
      {
        excludedRunIds: [],
        appliedRevision: 7,
        deferredCutoffEpoch: 5,
        isInvalidatedRunId: () => false,
      },
    ),
    [],
  );
});

test("superseded launch pending selection does not take newer status results", () => {
  const ownPending = { testRunId: 1, results: [] };
  const newerPending = { testRunId: 2, results: [] };
  const options = {
    excludedRunIds: [2, null],
    rulesCurrent: true,
    isInvalidatedRunId: () => false,
  };
  // Собственный pending старого контекста можно принять как чужой
  // завершённый результат, но pending с id нового теста по statusRunId
  // старый контекст не забирает.
  assert.equal(
    selectPendingResultsForSupersededLaunch(ownPending, options),
    ownPending,
  );
  assert.equal(
    selectPendingResultsForSupersededLaunch(newerPending, options),
    null,
  );
  // Pending без id принадлежит месту хранения в старом контексте. Известный
  // чужой завершённый прогон, пришедший во время полёта старого запуска,
  // тоже принимается как прежний, если это не новый активный тест.
  assert.deepEqual(
    selectPendingResultsForSupersededLaunch(
      { testRunId: null, results: [] },
      options,
    ),
    { testRunId: null, results: [] },
  );
  assert.deepEqual(
    selectPendingResultsForSupersededLaunch(
      { testRunId: 3, results: [] },
      options,
    ),
    { testRunId: 3, results: [] },
  );
  // Итоги старых правил и завершённые или инвалидированные прогоны не
  // воскресают через принятие pending старого контекста.
  assert.equal(
    selectPendingResultsForSupersededLaunch(ownPending, {
      ...options,
      rulesCurrent: false,
    }),
    null,
  );
  assert.equal(
    selectPendingResultsForSupersededLaunch(ownPending, {
      ...options,
      isInvalidatedRunId: (runId) => runId === 1,
    }),
    null,
  );
});

test("superseded excluded run ids keep own owners and exclude foreign owners", () => {
  // Снимок с id самого контекста не исключается, а чужие active snapshot,
  // current context и app.testRunId исключаются каждый по своему источнику.
  assert.deepEqual(
    buildSupersededLaunchExcludedRunIds({
      snapshotTesting: true,
      snapshotRunId: 1,
      contextRunId: 1,
      activeSnapshot: { runId: 2, belongsToContext: false },
      currentContext: { runId: 3, isContext: false },
      appRunId: 4,
    }),
    [null, 2, 3, 4],
  );
  // Внешний снимок исключается, но собственные active snapshot, current
  // context и app.testRunId не превращаются в чужие владельцы.
  assert.deepEqual(
    buildSupersededLaunchExcludedRunIds({
      snapshotTesting: true,
      snapshotRunId: 2,
      contextRunId: 1,
      activeSnapshot: { runId: 1, belongsToContext: true },
      currentContext: { runId: 1, isContext: true },
      appRunId: 1,
    }),
    [2, null, null, null],
  );
  assert.deepEqual(
    buildSupersededLaunchExcludedRunIds({
      snapshotTesting: false,
      snapshotRunId: 2,
      contextRunId: null,
      activeSnapshot: null,
      currentContext: null,
      appRunId: null,
    }),
    [null, null, null, null],
  );
});

test("superseded pending disposition defers excluded and drops finished or invalidated separately", () => {
  const excludedPending = { testRunId: 2, selectedStrategyIds: ["a"], results: [] };
  const baseOptions = {
    excludedRunIds: [2],
    contextRunId: 1,
    independentContextRunId: 1,
    contextCompositionIds: ["a"],
    rulesCurrent: true,
    isInvalidatedRunId: () => false,
  };
  const foreignDisposition = {
    ownership: "foreign",
    compositionKnownMatch: true,
    hasKnownForeignOwners: true,
    resultsAccepted: false,
  };
  // Исключённый pending текущего внешнего прогона откладывается, а не
  // принимается за старый и не теряется.
  assert.deepEqual(
    classifyPendingResultsForSupersededLaunch(excludedPending, baseOptions),
    { action: "defer", pending: excludedPending, ...foreignDisposition },
  );
  // Finished и barrier-invalidated — разные источники одного предиката в
  // store: каждый отдельно запрещает и принятие, и откладывание.
  const finishedRunIds = new Set([2]);
  assert.deepEqual(
    classifyPendingResultsForSupersededLaunch(excludedPending, {
      ...baseOptions,
      isInvalidatedRunId: (runId) => finishedRunIds.has(runId),
    }),
    { action: "drop", pending: null, ...foreignDisposition },
  );
  const invalidatedRunIds = new Set([2]);
  assert.deepEqual(
    classifyPendingResultsForSupersededLaunch(excludedPending, {
      ...baseOptions,
      isInvalidatedRunId: (runId) => invalidatedRunIds.has(runId),
    }),
    { action: "drop", pending: null, ...foreignDisposition },
  );
  assert.deepEqual(
    classifyPendingResultsForSupersededLaunch(excludedPending, {
      ...baseOptions,
      rulesCurrent: false,
    }),
    { action: "drop", pending: null, ...foreignDisposition },
  );
  // Доказанно свой даёт только независимый id ответа запуска; другой
  // независимый id — доказанно чужой, pending без id — неотличимый.
  assert.deepEqual(
    classifyPendingResultsForSupersededLaunch(
      { testRunId: 1, selectedStrategyIds: ["a"], results: [] },
      baseOptions,
    ),
    {
      action: "adopt",
      pending: { testRunId: 1, selectedStrategyIds: ["a"], results: [] },
      ownership: "own",
      compositionKnownMatch: true,
      hasKnownForeignOwners: true,
      resultsAccepted: true,
    },
  );
  assert.equal(
    classifyPendingResultsForSupersededLaunch(
      { testRunId: 3, selectedStrategyIds: ["a"], results: [] },
      baseOptions,
    ).ownership,
    "foreign",
  );
  assert.equal(
    classifyPendingResultsForSupersededLaunch(
      { testRunId: null, selectedStrategyIds: ["a"], results: [] },
      baseOptions,
    ).ownership,
    "indistinguishable",
  );
  // Id, привязанный reconcile к контексту, собственным pending не делает;
  // известный несовпадающий состав, наоборот, доказывает чужой.
  assert.equal(
    classifyPendingResultsForSupersededLaunch(
      { testRunId: 1, selectedStrategyIds: ["a"], results: [] },
      { ...baseOptions, excludedRunIds: [], independentContextRunId: null },
    ).ownership,
    "indistinguishable",
  );
  assert.equal(
    classifyPendingResultsForSupersededLaunch(
      { testRunId: 3, selectedStrategyIds: ["b"], results: [] },
      { ...baseOptions, excludedRunIds: [], independentContextRunId: null },
    ).ownership,
    "foreign",
  );
  const unknown = classifyPendingResultsForSupersededLaunch(
    { testRunId: null, selectedStrategyIds: null, results: [] },
    { ...baseOptions, excludedRunIds: [], independentContextRunId: null, contextCompositionIds: null },
  );
  assert.equal(unknown.ownership, "indistinguishable");
  assert.equal(unknown.compositionKnownMatch, false);
});

test("only own adopted pending resolves superseded launch in timeout mode", () => {
  // Таймаут invoke не отменяет запуск: чужой или отсутствующий pending не
  // разрешает старый контекст, собственный завершённый pending разрешает.
  assert.equal(shouldResolveSupersededLaunch("own", true), true);
  assert.equal(shouldResolveSupersededLaunch("foreign", true), false);
  assert.equal(shouldResolveSupersededLaunch("indistinguishable", true), false);
  assert.equal(shouldResolveSupersededLaunch({ ownership: "own", action: "defer", resultsAccepted: false }, true), false);
  assert.equal(shouldResolveSupersededLaunch(null, true), false);
  // Обычный superseded-путь разрешает старый контекст независимо от pending.
  assert.equal(shouldResolveSupersededLaunch("own", false), true);
  assert.equal(shouldResolveSupersededLaunch("foreign", false), true);
  assert.equal(shouldResolveSupersededLaunch(null, false), true);
});

test("terminal launch clears pending only for its own context", () => {
  // Своё ожидание терминальная ветка закрывает даже поверх внешнего теста:
  // у внешнего прогона локального токена ожидания нет.
  assert.equal(
    shouldClearTestPendingForTerminalLaunch({
      pendingOwnerToken: 7,
      contextToken: 7,
    }),
    true,
  );
  // Ожидание более нового локального запуска старый контекст не снимает.
  assert.equal(
    shouldClearTestPendingForTerminalLaunch({
      pendingOwnerToken: 8,
      contextToken: 7,
    }),
    false,
  );
  assert.equal(
    shouldClearTestPendingForTerminalLaunch({
      pendingOwnerToken: null,
      contextToken: 7,
    }),
    false,
  );
});

test("foreign adopted pending does not suppress launch error", () => {
  // Доказанно свой pending подавляет ошибку, доказанно чужой — нет.
  assert.equal(shouldShowLaunchErrorAfterPendingAdoption("own"), false);
  assert.equal(shouldShowLaunchErrorAfterPendingAdoption("foreign"), true);
  assert.equal(shouldShowLaunchErrorAfterPendingAdoption(null), true);
  // Неотличимый подавляет только поверх принятых результатов при известном
  // совпавшем составе и без известных чужих владельцев.
  const indistinguishable = {
    ownership: "indistinguishable",
    compositionKnownMatch: true,
    hasKnownForeignOwners: false,
    resultsAccepted: true,
  };
  assert.equal(shouldShowLaunchErrorAfterPendingAdoption(indistinguishable), false);
  assert.equal(shouldShowLaunchErrorAfterPendingAdoption({ ...indistinguishable, compositionKnownMatch: false }), true);
  assert.equal(shouldShowLaunchErrorAfterPendingAdoption({ ...indistinguishable, hasKnownForeignOwners: true }), true);
  assert.equal(shouldShowLaunchErrorAfterPendingAdoption({ ...indistinguishable, resultsAccepted: false }), true);
});

test("launch error testing snapshot is stale for finished and invalidated runs before composition match", () => {
  const finishedRunIds = new Set([2]);
  const invalidatedRunIds = new Set([3]);
  const isInvalidatedRunId = (runId) =>
    finishedRunIds.has(runId) || invalidatedRunIds.has(runId);
  // Совпадение состава не подтверждает завершённый прогон на cleanup.
  assert.equal(
    classifyLaunchErrorTestingSnapshot({
      statusRunId: 2,
      matchesLaunch: true,
      isInvalidatedRunId,
    }),
    "stale",
  );
  // Инвалидированный барьером прогон тоже stale до ветки несовпадения.
  assert.equal(
    classifyLaunchErrorTestingSnapshot({
      statusRunId: 3,
      matchesLaunch: false,
      isInvalidatedRunId,
    }),
    "stale",
  );
  assert.equal(
    classifyLaunchErrorTestingSnapshot({
      statusRunId: 4,
      matchesLaunch: true,
      isInvalidatedRunId,
    }),
    "matching",
  );
  assert.equal(
    classifyLaunchErrorTestingSnapshot({
      statusRunId: 4,
      matchesLaunch: false,
      isInvalidatedRunId,
    }),
    "mismatch",
  );
  assert.equal(
    classifyLaunchErrorTestingSnapshot({
      statusRunId: null,
      matchesLaunch: true,
      isInvalidatedRunId,
    }),
    "matching",
  );
});

test("launch error mismatch pending disposition defers current external run and drops stale sources", () => {
  const currentPending = { testRunId: 2, results: [] };
  const baseOptions = {
    statusRunId: 2,
    rulesCurrent: true,
    isInvalidatedRunId: () => false,
  };
  // Pending текущего внешнего прогона откладывается до переоценки по статусу.
  assert.deepEqual(
    classifyPendingResultsForLaunchErrorMismatch(currentPending, baseOptions),
    { action: "defer", pending: currentPending },
  );
  const finishedRunIds = new Set([2]);
  assert.deepEqual(
    classifyPendingResultsForLaunchErrorMismatch(currentPending, {
      ...baseOptions,
      isInvalidatedRunId: (runId) => finishedRunIds.has(runId),
    }),
    { action: "drop", pending: null },
  );
  const invalidatedRunIds = new Set([2]);
  assert.deepEqual(
    classifyPendingResultsForLaunchErrorMismatch(currentPending, {
      ...baseOptions,
      isInvalidatedRunId: (runId) => invalidatedRunIds.has(runId),
    }),
    { action: "drop", pending: null },
  );
  assert.deepEqual(
    classifyPendingResultsForLaunchErrorMismatch(currentPending, {
      ...baseOptions,
      rulesCurrent: false,
    }),
    { action: "drop", pending: null },
  );
  // Pending другого завершённого прогона и собственный pending без id
  // принимаются, а не откладываются по чужому statusRunId.
  assert.deepEqual(
    classifyPendingResultsForLaunchErrorMismatch(
      { testRunId: 1, results: [] },
      baseOptions,
    ),
    { action: "adopt", pending: { testRunId: 1, results: [] } },
  );
  assert.deepEqual(
    classifyPendingResultsForLaunchErrorMismatch(
      { testRunId: null, results: [] },
      baseOptions,
    ),
    { action: "adopt", pending: { testRunId: null, results: [] } },
  );
  assert.deepEqual(
    classifyPendingResultsForLaunchErrorMismatch(null, baseOptions),
    { action: "none", pending: null },
  );
});
