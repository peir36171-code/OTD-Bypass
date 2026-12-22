/**
 * Чистая модель барьера поздних результатов теста.
 *
 * Барьер — не boolean: у него есть эпоха, набор инвалидированных прогонов и
 * прогоны, подтверждённо начавшиеся уже в текущей эпохе. Boolean не отличал
 * «тот же остановленный прогон» от «новый прогон после барьера» и «запуск,
 * начавшийся до барьера» от запуска после него, из-за чего поздние итоги
 * проходили по совпадению активного id или по одному факту идущего запуска.
 *
 * Неизвестный UI прогон при активном барьере не отбрасывается окончательно:
 * он откладывается до ближайшего подтверждённого снимка статуса и
 * переоценивается по id. Иначе внешний тест, успевший завершиться до
 * force-refresh, пропадал бы навсегда. Инвалидированный id отбрасывается
 * всегда. Отложенный итог переживает следующий барьер, если только тот не
 * поднят с отсечкой отложенных (смена правил): тогда он мог относиться к
 * старым правилам и не должен примениться к новому манифесту.
 *
 * @typedef {object} TestResultsBarrier
 * @property {number} epoch
 * @property {boolean} active
 * @property {Set<number>} invalidatedRunIds
 * @property {Map<number, number>} confirmedRunEpochs
 * @property {number} deferredCutoffEpoch
 */

/**
 * Сколько идентификаторов прогонов помним без подтверждённого перезапуска
 * службы. Временная ошибка статуса идентичность не сбрасывает, поэтому
 * множества инвалидированных и завершённых прогонов ограничиваем явно:
 * самые старые id вытесняются, а не копятся за всю жизнь GUI.
 */
export const MAX_REMEMBERED_TEST_RUN_IDS = 128;

/** @template T @param {Set<T> | Map<T, unknown>} collection */
function trimRememberedRunIds(collection) {
  while (collection.size > MAX_REMEMBERED_TEST_RUN_IDS) {
    const oldest = collection.keys().next().value;
    if (oldest === undefined) break;
    collection.delete(oldest);
  }
}

/** @returns {TestResultsBarrier} */
export function createTestResultsBarrier() {
  return {
    epoch: 0,
    active: false,
    invalidatedRunIds: new Set(),
    confirmedRunEpochs: new Map(),
    deferredCutoffEpoch: 0,
  };
}

/**
 * @param {TestResultsBarrier} barrier
 * @param {number | null | undefined} runId
 */
export function invalidateTestRun(barrier, runId) {
  if (runId === null || runId === undefined) return;
  // Повторная инвалидация обновляет свежесть id: вытесняются именно самые
  // давно не встречавшиеся прогоны.
  barrier.invalidatedRunIds.delete(runId);
  barrier.invalidatedRunIds.add(runId);
  trimRememberedRunIds(barrier.invalidatedRunIds);
  barrier.confirmedRunEpochs.delete(runId);
}

/**
 * Запоминает завершённый прогон в ограниченном множестве. Временная ошибка
 * статуса это множество не очищает, поэтому размер ограничиваем здесь.
 *
 * @param {Set<number>} finishedRunIds
 * @param {number | null | undefined} runId
 */
export function rememberTestRunId(finishedRunIds, runId) {
  if (runId === null || runId === undefined) return;
  finishedRunIds.delete(runId);
  finishedRunIds.add(runId);
  trimRememberedRunIds(finishedRunIds);
}

/**
 * Фактически известный состав запуска.
 *
 * `selectedStrategyIds === null` означает полный тест только вместе с
 * известным манифестом. Без манифеста состав неизвестен: пустое совпадение
 * не доказывает владение снимком и не даёт права отменять или принимать
 * чужой прогон.
 *
 * @param {string[] | null | undefined} selectedStrategyIds
 * @param {string[] | null | undefined} manifestStrategyIds
 * @returns {string[] | null}
 */
export function knownStrategyCompositionIds(
  selectedStrategyIds,
  manifestStrategyIds,
) {
  if (Array.isArray(selectedStrategyIds)) {
    return selectedStrategyIds.length
      ? [...new Set(selectedStrategyIds)]
      : null;
  }
  if (
    selectedStrategyIds === null &&
    Array.isArray(manifestStrategyIds) &&
    manifestStrategyIds.length
  ) {
    return [...new Set(manifestStrategyIds)];
  }
  return null;
}

/**
 * Точное совпадение двух фактически известных составов.
 *
 * Неизвестный или пустой состав с любой стороны — отсутствие доказательства,
 * а не vacuous match.
 *
 * @param {string[] | null | undefined} launchCompositionIds
 * @param {string[] | null | undefined} snapshotCompositionIds
 * @returns {boolean}
 */
export function exactKnownStrategyCompositionMatch(
  launchCompositionIds,
  snapshotCompositionIds,
) {
  if (
    !Array.isArray(launchCompositionIds) ||
    !Array.isArray(snapshotCompositionIds) ||
    launchCompositionIds.length === 0 ||
    snapshotCompositionIds.length === 0
  ) {
    return false;
  }
  const launch = new Set(launchCompositionIds);
  const snapshot = new Set(snapshotCompositionIds);
  return (
    launch.size === snapshot.size &&
    [...launch].every((id) => snapshot.has(id))
  );
}

/**
 * Подтверждённая новая жизнь службы по двум успешным снимкам статуса.
 * Ошибка чтения статуса сюда не входит: она не доказывает перезапуск и не
 * должна сбрасывать идентичность прогонов. Если обе службы сообщили
 * daemon_boot_id, он авторитетен: разный id — перезапуск независимо от
 * uptime, протокола и версии, одинаковый — тот же процесс. Если id нет хотя
 * бы в одном снимке, для старой службы остаются прежние признаки: смена
 * протокола или версии приложения и откат uptime назад.
 *
 * @param {{ protocol_version?: number, app_version?: string, uptime_secs?: number, daemon_boot_id?: string | null } | null | undefined} previous
 * @param {{ protocol_version?: number, app_version?: string, uptime_secs?: number, daemon_boot_id?: string | null } | null | undefined} current
 * @returns {boolean}
 */
export function isDaemonRestartSnapshot(previous, current) {
  if (!previous || !current) return false;
  if (
    typeof previous.daemon_boot_id === "string" &&
    previous.daemon_boot_id.length > 0 &&
    typeof current.daemon_boot_id === "string" &&
    current.daemon_boot_id.length > 0
  ) {
    return previous.daemon_boot_id !== current.daemon_boot_id;
  }
  if (previous.protocol_version !== current.protocol_version) return true;
  if (
    previous.app_version &&
    current.app_version &&
    previous.app_version !== current.app_version
  ) {
    return true;
  }
  const previousUptime = Number(previous.uptime_secs);
  const currentUptime = Number(current.uptime_secs);
  return (
    Number.isFinite(previousUptime) &&
    Number.isFinite(currentUptime) &&
    currentUptime + 2 < previousUptime
  );
}

/**
 * Поднимает барьер в новой эпохе. Известный прогон, ради которого барьер
 * поднят, инвалидируется здесь же, до любого await вызывающего: событие его
 * результатов может уже стоять в очереди.
 *
 * @param {TestResultsBarrier} barrier
 * @param {number | null | undefined} [runId]
 * @param {boolean} [dropDeferred] отложенные итоги прежних эпох больше не применимы
 * @returns {number} новая эпоха
 */
export function raiseBarrier(barrier, runId = null, dropDeferred = false) {
  barrier.epoch += 1;
  barrier.active = true;
  if (dropDeferred) barrier.deferredCutoffEpoch = barrier.epoch;
  invalidateTestRun(barrier, runId);
  return barrier.epoch;
}

/**
 * @param {TestResultsBarrier} barrier
 * @param {number | null | undefined} runId
 * @returns {boolean}
 */
export function isTestRunInvalidated(barrier, runId) {
  return runId !== null && runId !== undefined && barrier.invalidatedRunIds.has(runId);
}

/**
 * Снимок статуса подтвердил прогон в текущей эпохе. Инвалидированный прогон
 * подтверждением не воскрешается: снимок мог быть снят до остановки.
 *
 * @param {TestResultsBarrier} barrier
 * @param {number | null | undefined} runId
 * @returns {boolean} принят ли прогон как подтверждённый
 */
export function confirmTestRun(barrier, runId) {
  if (runId === null || runId === undefined || isTestRunInvalidated(barrier, runId)) {
    return false;
  }
  barrier.confirmedRunEpochs.delete(runId);
  barrier.confirmedRunEpochs.set(runId, barrier.epoch);
  trimRememberedRunIds(barrier.confirmedRunEpochs);
  return true;
}

/**
 * Подтверждённый снимок статуса обработан: граница, ради которой барьер
 * держался, пройдена. Эпоха и инвалидированные id сохраняются — поздний итог
 * остановленного прогона не пройдёт и после снятия барьера.
 *
 * @param {TestResultsBarrier} barrier
 */
export function acknowledgeBarrierSnapshot(barrier) {
  barrier.active = false;
}

/**
 * Новая жизнь службы: идентификаторы прогонов прежней не сравниваем.
 *
 * @param {TestResultsBarrier} barrier
 */
export function resetTestRunIdentity(barrier) {
  barrier.invalidatedRunIds.clear();
  barrier.confirmedRunEpochs.clear();
  barrier.deferredCutoffEpoch = barrier.epoch;
}

/**
 * Решение по пришедшим результатам.
 *
 * `matchesActiveRun` при активном барьере допустим только для прогона,
 * подтверждённого снимком уже в текущей эпохе; `pendingForLaunch` — только
 * если барьер не поднимался после начала запуска (`launchEpoch` захвачен в
 * момент запуска). Известный чужой завершённый прогон принимается как
 * прежний (`adopt`): вызывающий обновляет снимок прежних результатов и
 * промежуточный вид активного теста, но не закрывает сам активный прогон.
 * Остальное с известным id откладывается, а не теряется.
 * Итог без id при активном барьере переоценить не по чему: он допустим
 * только как ранний итог запуска, начавшегося уже после барьера, и его
 * принадлежность уточнит ответ запуска.
 *
 * @param {TestResultsBarrier} barrier
 * @param {object} input
 * @param {number | null} input.runId
 * @param {number | null} input.activeRunId
 * @param {boolean} [input.launching]
 * @param {number | null} [input.launchEpoch]
 * @returns {"accept" | "adopt" | "pending-launch" | "defer" | "drop"}
 */
export function classifyTestResults(barrier, input) {
  const { runId, activeRunId, launching = false, launchEpoch = null } = input;
  if (isTestRunInvalidated(barrier, runId)) return "drop";
  if (runId !== null && activeRunId !== null && runId !== activeRunId) {
    // Итоги известного другого прогона не закрывают текущий и не теряются
    // в отложенных: вызывающий сразу примет их как прежние для активного
    // теста. Инвалидированный чужой прогон уже отсечён проверкой выше.
    return "adopt";
  }
  if (!barrier.active) return launching ? "pending-launch" : "accept";
  if (runId === null) {
    // Старая служба id не помечает: итоги запуска, начавшегося уже после
    // барьера, уточнит ответ запуска; остальные при барьере не различить.
    return launching && launchEpoch === barrier.epoch ? "pending-launch" : "drop";
  }
  const matchesActiveRun =
    activeRunId !== null &&
    runId === activeRunId &&
    barrier.confirmedRunEpochs.get(runId) === barrier.epoch;
  if (matchesActiveRun) return launching ? "pending-launch" : "accept";
  const pendingForLaunch = launching && launchEpoch === barrier.epoch;
  if (pendingForLaunch) return "pending-launch";
  return "defer";
}

/**
 * Блокирует ли ещё не разрешённый запуск отложенный итог.
 *
 * Контекст запуска может остаться неразрешённым навсегда, если invoke завис:
 * он нужен только для позднего ответа и точечной отмены при конфликте.
 * Поэтому блокировка действует лишь внутри grace-периода неопределённого
 * запуска; после его истечения итог переоценивается по снимку статуса.
 *
 * @param {{ barrierEpoch: number }} entry
 * @param {Array<{ resolved: boolean, uncertain: boolean, uncertainUntil: number, barrierEpoch: number }>} contexts
 * @param {number} [now]
 * @returns {boolean}
 */
export function isDeferredBlockedByLaunch(entry, contexts, now = Date.now()) {
  return contexts.some(
    (context) =>
      !context.resolved &&
      entry.barrierEpoch >= context.barrierEpoch &&
      context.uncertain &&
      now < context.uncertainUntil,
  );
}

/**
 * Переоценка отложенного итога по подтверждённому снимку статуса.
 *
 * Снимок без теста доказывает, что неинвалидированный прогон завершился, —
 * это и есть внешний тест, закончившийся до force-refresh. Снимок с другим
 * известным прогоном доказывает то же самое. Снимок testing без id ничего не
 * различает, поэтому итог ждёт следующего снимка.
 *
 * @param {TestResultsBarrier} barrier
 * @param {{ testRunId: number | null, barrierEpoch: number }} entry
 * @param {{ testing: boolean, testRunId: number | null }} snapshot
 * @returns {"accept" | "defer" | "drop"}
 */
export function reevaluateDeferredTestResults(barrier, entry, snapshot) {
  if (entry.testRunId === null || isTestRunInvalidated(barrier, entry.testRunId)) {
    return "drop";
  }
  if (entry.barrierEpoch < barrier.deferredCutoffEpoch) return "drop";
  if (!snapshot.testing) return "accept";
  if (snapshot.testRunId === null) return "defer";
  return "accept";
}

/**
 * Оставляет только отложенные итоги с актуальной ревизией применённых
 * результатов. Уже устаревшая по ревизии запись при переоценке удаляется,
 * а не остаётся в отложенных навсегда и не принимается.
 *
 * @template {{ appliedRevision: number }} T
 * @param {T[]} entries
 * @param {number} appliedRevision
 * @returns {T[]}
 */
export function retainCurrentDeferredTestResults(entries, appliedRevision) {
  return entries.filter((entry) => entry.appliedRevision === appliedRevision);
}

/**
 * Выбирает отложенные итоги чужих завершённых прогонов, которые ещё можно
 * принять как прежние перед прямым применением результатов собственного
 * прогона. Собственный прогон исключается по всем известным идентификаторам:
 * его итоги применит вызывающий, а не принятие как внешних. Инвалидированные
 * и завершённые прогоны, итоги старых правил ниже отсечки и записи с уже
 * устаревшей ревизией не воскресают.
 *
 * @template {{ testRunId: number | null, barrierEpoch: number, appliedRevision: number }} T
 * @param {T[]} entries
 * @param {object} options
 * @param {Array<number | null>} [options.excludedRunIds]
 * @param {number} options.appliedRevision
 * @param {number} options.deferredCutoffEpoch
 * @param {(runId: number) => boolean} [options.isInvalidatedRunId]
 * @returns {T[]}
 */
export function selectCurrentExternalDeferredTestResults(entries, options) {
  const excludedRunIds = new Set(options.excludedRunIds ?? []);
  const isInvalidatedRunId = options.isInvalidatedRunId ?? (() => false);
  return entries.filter((entry) => {
    const runId = entry.testRunId;
    return (
      runId !== null &&
      !excludedRunIds.has(runId) &&
      entry.appliedRevision === options.appliedRevision &&
      entry.barrierEpoch >= options.deferredCutoffEpoch &&
      !isInvalidatedRunId(runId)
    );
  });
}

/**
 * Выбирает pending, хранящийся в старом контексте запуска, для принятия как
 * чужого завершённого результата, когда уже активен более новый тест.
 *
 * В старом контексте может лежать как его собственный итог, так и итог
 * чужого прогона, завершившегося во время полёта команды запуска: оба
 * принимаются как прежние для нового теста. Итог нового теста по
 * statusRunId и другим известным id нового теста, итоги старых правил и
 * завершённые или инвалидированные прогоны не принимаются. Итог без id
 * допустим только как pending этого контекста, а не как результат,
 * найденный по снимку статуса нового теста.
 *
 * @template {{ testRunId: number | null }} T
 * @param {T | null | undefined} pending
 * @param {object} [options]
 * @param {Array<number | null>} [options.excludedRunIds]
 * @param {boolean} [options.rulesCurrent]
 * @param {(runId: number) => boolean} [options.isInvalidatedRunId]
 * @returns {T | null}
 */
export function selectPendingResultsForSupersededLaunch(pending, options) {
  if (!pending) return null;
  const pendingRunId = pending.testRunId ?? null;
  const excludedRunIds = new Set(options?.excludedRunIds ?? []);
  const isInvalidatedRunId = options?.isInvalidatedRunId ?? (() => false);
  if (options?.rulesCurrent === false) return null;
  if (pendingRunId !== null && excludedRunIds.has(pendingRunId)) return null;
  if (pendingRunId !== null && isInvalidatedRunId(pendingRunId)) return null;
  return pending;
}

/**
 * Собирает id прогонов, чьи pending старый контекст не должен принимать как
 * завершённые результаты при разрешении superseded-запуска.
 *
 * Снимок с id самого контекста не исключается: он может быть собственным
 * прогоном. Чужие active snapshot, current context и app.testRunId
 * исключаются, потому что их pending нельзя забирать по снимку нового теста.
 *
 * @param {object} input
 * @param {boolean} input.snapshotTesting
 * @param {number | null} [input.snapshotRunId]
 * @param {number | null} input.contextRunId
 * @param {{ runId: number | null, belongsToContext: boolean } | null} [input.activeSnapshot]
 * @param {{ runId: number | null, isContext: boolean } | null} [input.currentContext]
 * @param {number | null} input.appRunId
 * @returns {Array<number | null>}
 */
export function buildSupersededLaunchExcludedRunIds(input) {
  return [
    input.snapshotTesting && input.snapshotRunId !== input.contextRunId
      ? (input.snapshotRunId ?? null)
      : null,
    input.activeSnapshot && !input.activeSnapshot.belongsToContext
      ? input.activeSnapshot.runId
      : null,
    input.currentContext && !input.currentContext.isContext
      ? input.currentContext.runId
      : null,
    input.appRunId !== input.contextRunId ? input.appRunId : null,
  ];
}

/**
 * Решение по pending старого контекста при разрешении superseded-запуска.
 *
 * Исключённый pending текущего внешнего прогона откладывается до переоценки
 * по статусу, а не теряется. Итоги старых правил и завершённые или
 * инвалидированные прогоны отбрасываются: предикат в store объединяет
 * finished и barrier-invalidated, а откладывание в store всё равно отклонило
 * бы такие итоги.
 *
 * @template {{ testRunId: number | null, selectedStrategyIds?: string[] | null }} T
 * @param {T | null | undefined} pending
 * @param {object} [options]
 * @param {Array<number | null>} [options.excludedRunIds]
 * @param {number | null} [options.contextRunId] id, связанный с контекстом любым путём
 * @param {number | null} [options.independentContextRunId] id только из ответа собственного запуска
 * @param {Array<number | null>} [options.knownForeignRunIds]
 * @param {string[] | null} [options.contextCompositionIds]
 * @param {string[] | null} [options.contextSelectedStrategyIds]
 * @param {string[] | null} [options.manifestStrategyIds]
 * @param {boolean} [options.rulesCurrent]
 * @param {(runId: number) => boolean} [options.isInvalidatedRunId]
 * @returns {{ action: "adopt" | "defer", pending: T, ownership: "own" | "foreign" | "indistinguishable", compositionKnownMatch: boolean, hasKnownForeignOwners: boolean, resultsAccepted: boolean } | { action: "drop" | "none", pending: null, ownership: "own" | "foreign" | "indistinguishable" | null, compositionKnownMatch: boolean, hasKnownForeignOwners: boolean, resultsAccepted: boolean }}
 */
export function classifyPendingResultsForSupersededLaunch(pending, options) {
  const independentContextRunId = options?.independentContextRunId ?? null;
  const knownForeignRunIds = new Set(
    [
      ...(options?.knownForeignRunIds ?? []),
      ...(options?.excludedRunIds ?? []),
    ].filter(
      (runId) => runId !== null && runId !== independentContextRunId,
    ),
  );
  const hasKnownForeignOwners = knownForeignRunIds.size > 0;
  if (!pending) {
    return {
      action: "none",
      pending: null,
      ownership: null,
      compositionKnownMatch: false,
      hasKnownForeignOwners,
      resultsAccepted: false,
    };
  }
  const pendingRunId = pending.testRunId ?? null;
  const contextCompositionIds =
    options?.contextCompositionIds ??
    knownStrategyCompositionIds(
      options?.contextSelectedStrategyIds,
      options?.manifestStrategyIds,
    );
  const pendingCompositionIds = Array.isArray(pending.selectedStrategyIds)
    ? pending.selectedStrategyIds
    : null;
  const compositionKnownMatch = exactKnownStrategyCompositionMatch(
    contextCompositionIds,
    pendingCompositionIds,
  );
  const compositionKnownMismatch = Boolean(
    contextCompositionIds &&
      pendingCompositionIds?.length &&
      !compositionKnownMatch,
  );
  // Доказанно свой pending даёт только независимый id ответа запуска.
  // Id, привязанный reconcile к context/active snapshot, и pending без id
  // не отличают собственный итог от внешнего того же или неизвестного
  // состава. Известный чужой владелец и известный несовпадающий состав,
  // наоборот, доказывают чужой pending.
  /** @type {"own" | "foreign" | "indistinguishable"} */
  let ownership = "indistinguishable";
  if (pendingRunId !== null && independentContextRunId !== null) {
    ownership = pendingRunId === independentContextRunId ? "own" : "foreign";
  } else if (
    (pendingRunId !== null && knownForeignRunIds.has(pendingRunId)) ||
    compositionKnownMismatch
  ) {
    ownership = "foreign";
  }
  const selectedPending = selectPendingResultsForSupersededLaunch(pending, options);
  if (selectedPending) {
    return {
      action: "adopt",
      pending: selectedPending,
      ownership,
      compositionKnownMatch,
      hasKnownForeignOwners,
      resultsAccepted: true,
    };
  }
  const isInvalidatedRunId = options?.isInvalidatedRunId ?? (() => false);
  if (
    pending.testRunId !== null &&
    options?.rulesCurrent !== false &&
    !isInvalidatedRunId(pending.testRunId)
  ) {
    return {
      action: "defer",
      pending,
      ownership,
      compositionKnownMatch,
      hasKnownForeignOwners,
      resultsAccepted: false,
    };
  }
  return {
    action: "drop",
    pending: null,
    ownership,
    compositionKnownMatch,
    hasKnownForeignOwners,
    resultsAccepted: false,
  };
}

/**
 * Можно ли разрешить старый контекст после обработки его pending.
 *
 * В обычном superseded-пути контекст разрешается всегда: более новый тест уже
 * владеет снимком и ожиданием. В режиме таймаута invoke не отменён, поэтому
 * чужой завершённый или отложенный pending не доказывает, что старый запуск
 * уже не стартует поздно; контекст разрешает только собственный pending.
 *
 * @param {"own" | "foreign" | "indistinguishable" | { ownership?: "own" | "foreign" | "indistinguishable" | null, action?: string, resultsAccepted?: boolean } | null} adoptedPending
 * @param {boolean} [onlyIfOwnPendingAdopted]
 * @returns {boolean}
 */
export function shouldResolveSupersededLaunch(
  adoptedPending,
  onlyIfOwnPendingAdopted = false,
) {
  const ownership =
    typeof adoptedPending === "string"
      ? adoptedPending
      : (adoptedPending?.ownership ?? null);
  // Неотличимый pending в timeout-режиме контекст не разрешает: invoke ещё
  // способен поздно стартовать, а итог мог принадлежать внешнему прогону.
  // Отложенный или отброшенный pending тоже не разрешает контекст, даже
  // если его принадлежность доказана: результаты ещё не приняты.
  if (!onlyIfOwnPendingAdopted) return true;
  return (
    ownership === "own" &&
    (typeof adoptedPending !== "object" ||
      ((adoptedPending?.action === undefined ||
        adoptedPending.action === "adopt") &&
        adoptedPending?.resultsAccepted !== false))
  );
}

/**
 * Терминальная ветка запуска снимает ожидание подтверждения daemon только
 * своего контекста. Более новый локальный запуск владеет ожиданием по своему
 * токену, а внешний тест токена ожидания не меняет: старое ожидание в этом
 * случае всё равно нужно закрыть, иначе следующий снимок без testing снова
 * покажет фантомный тест.
 *
 * @param {object} input
 * @param {number | null} input.pendingOwnerToken
 * @param {number} input.contextToken
 * @returns {boolean}
 */
export function shouldClearTestPendingForTerminalLaunch(input) {
  return (
    input.pendingOwnerToken !== null &&
    input.pendingOwnerToken === input.contextToken
  );
}

/**
 * Принятые итоги чужого завершённого прогона не объясняют ошибку собственного
 * запуска и не подавляют её сообщение. Доказанно собственный pending ошибку
 * подавляет. Неотличимый pending подавляет её только поверх уже принятых
 * результатов при фактически известном совпавшем составе и отсутствии
 * известных чужих владельцев; иначе ошибка остаётся видимой.
 *
 * @param {"own" | "foreign" | "indistinguishable" | { ownership?: "own" | "foreign" | "indistinguishable" | null, compositionKnownMatch?: boolean, hasKnownForeignOwners?: boolean, resultsAccepted?: boolean } | null} adoptedPending
 * @param {object} [options]
 * @param {boolean} [options.compositionKnownMatch]
 * @param {boolean} [options.hasKnownForeignOwners]
 * @param {boolean} [options.resultsAccepted]
 * @returns {boolean}
 */
export function shouldShowLaunchErrorAfterPendingAdoption(
  adoptedPending,
  options = {},
) {
  const ownership =
    typeof adoptedPending === "string"
      ? adoptedPending
      : (adoptedPending?.ownership ?? null);
  if (
    typeof adoptedPending === "object" &&
    adoptedPending?.resultsAccepted === false
  ) {
    return true;
  }
  if (ownership === "own") return false;
  if (ownership !== "indistinguishable") return true;
  const compositionKnownMatch =
    options.compositionKnownMatch ??
    (typeof adoptedPending === "object"
      ? adoptedPending?.compositionKnownMatch
      : undefined) ??
    false;
  const hasKnownForeignOwners =
    options.hasKnownForeignOwners ??
    (typeof adoptedPending === "object"
      ? adoptedPending?.hasKnownForeignOwners
      : undefined) ??
    true;
  const resultsAccepted =
    options.resultsAccepted ??
    (typeof adoptedPending === "object"
      ? adoptedPending?.resultsAccepted
      : undefined) ??
    false;
  return !(
    resultsAccepted &&
    compositionKnownMatch &&
    !hasKnownForeignOwners
  );
}

/**
 * Классифицирует testing-снимок при ошибке запуска.
 *
 * Завершённый или инвалидированный прогон проверяем до совпадения состава:
 * daemon ещё может показывать его на cleanup, но такой снимок не подтверждает
 * старый запуск, и по его id нельзя забирать pending или deferred.
 *
 * @param {object} input
 * @param {number | null} input.statusRunId
 * @param {boolean} input.matchesLaunch
 * @param {(runId: number) => boolean} [input.isInvalidatedRunId]
 * @returns {"stale" | "matching" | "mismatch"}
 */
export function classifyLaunchErrorTestingSnapshot(input) {
  const isInvalidatedRunId = input.isInvalidatedRunId ?? (() => false);
  if (input.statusRunId !== null && isInvalidatedRunId(input.statusRunId)) {
    return "stale";
  }
  return input.matchesLaunch ? "matching" : "mismatch";
}

/**
 * Решение по pending при несовпадении testing-снимка с запуском.
 *
 * Pending уже пришедшего результата текущего внешнего прогона откладывается
 * до переоценки по статусу, а не выбрасывается из-за несовпадения со старым
 * контекстом. Собственный pending без id и завершённый pending другого
 * прогона принимаются; итоги старых правил и завершённые или
 * инвалидированные прогоны отбрасываются.
 *
 * @template {{ testRunId: number | null }} T
 * @param {T | null | undefined} pending
 * @param {object} [options]
 * @param {number | null} [options.statusRunId]
 * @param {boolean} [options.rulesCurrent]
 * @param {(runId: number) => boolean} [options.isInvalidatedRunId]
 * @returns {{ action: "adopt" | "defer", pending: T } | { action: "drop" | "none", pending: null }}
 */
export function classifyPendingResultsForLaunchErrorMismatch(pending, options) {
  if (!pending) return { action: "none", pending: null };
  const pendingRunId = pending.testRunId ?? null;
  const isInvalidatedRunId = options?.isInvalidatedRunId ?? (() => false);
  if (
    options?.rulesCurrent === false ||
    (pendingRunId !== null && isInvalidatedRunId(pendingRunId))
  ) {
    return { action: "drop", pending: null };
  }
  if (pendingRunId !== null && pendingRunId === options?.statusRunId) {
    return { action: "defer", pending };
  }
  return { action: "adopt", pending };
}

/**
 * Переносит ревизию временно заблокированных отложенных итогов через
 * принятие соседних итогов. Блокировка grace-периодом временная: принятие
 * другого итога увеличивает ревизию, но не должно делать заблокированный
 * итог устаревшим к следующему снимку.
 *
 * @template {{ appliedRevision: number }} T
 * @param {T[]} entries
 * @param {number} fromRevision
 * @param {number} toRevision
 */
export function carryDeferredAppliedRevision(entries, fromRevision, toRevision) {
  if (fromRevision === toRevision) return;
  for (const entry of entries) {
    if (entry.appliedRevision === fromRevision) {
      entry.appliedRevision = toRevision;
    }
  }
}
