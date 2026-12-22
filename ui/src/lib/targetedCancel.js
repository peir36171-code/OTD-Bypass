/**
 * Чистая логика учёта точечных отмен теста и доказательства владения
 * текущим прогоном.
 *
 * Сама отмена живёт в store, а здесь только состояние попыток и решения,
 * которые нельзя принимать по одному совпадению или незнанию состава:
 * фактическое завершение зависшей попытки сбрасывает серию таймаутов, число
 * запомненных попыток ограничено, а внешний прогон не отменяется и не
 * принимается как собственный по прежнему снимку, ошибке, таймауту или id,
 * привязанному reconcile во время того же refresh.
 *
 * @typedef {object} TargetedCancelAttempt
 * @property {number} startedAt
 * @property {number} nextAllowedAt
 * @property {boolean} settled
 * @property {number} timeoutStreak
 */

import {
  exactKnownStrategyCompositionMatch,
  isDeferredBlockedByLaunch,
  knownStrategyCompositionIds,
} from "./testBarrier.js";

export {
  exactKnownStrategyCompositionMatch,
  knownStrategyCompositionIds,
};

/** Сколько попыток точечной отмены помним одновременно. */
export const MAX_TARGETED_CANCEL_ATTEMPTS = 128;

/**
 * Попытка фактически завершилась, пусть и после таймаута ожидания.
 * Серия таймаутов сбрасывается: следующий повтор не должен наследовать
 * увеличенный cooldown, если между зависаниями было завершение.
 *
 * @param {TargetedCancelAttempt} attempt
 * @param {number} now
 * @param {number} settledCooldownMs
 */
export function markTargetedCancelSettled(attempt, now, settledCooldownMs) {
  attempt.settled = true;
  attempt.timeoutStreak = 0;
  if (now >= attempt.nextAllowedAt) {
    attempt.nextAllowedAt = now + settledCooldownMs;
  }
}

/**
 * Чистит завершённые попытки старше срока хранения и ограничивает размер
 * карты, вытесняя самые старые записи. Защищённый ключ — активный повтор
 * того же id: его cooldown вытеснение не ломает.
 *
 * @template K
 * @param {Map<K, TargetedCancelAttempt>} attempts
 * @param {number} now
 * @param {number} settledRetentionMs
 * @param {number} [maxAttempts]
 * @param {K} [protectKey]
 */
export function pruneTargetedCancelAttempts(
  attempts,
  now,
  settledRetentionMs,
  maxAttempts = MAX_TARGETED_CANCEL_ATTEMPTS,
  protectKey = undefined,
) {
  for (const [key, attempt] of attempts) {
    if (
      key !== protectKey &&
      attempt.settled &&
      now - attempt.nextAllowedAt > settledRetentionMs
    ) {
      attempts.delete(key);
    }
  }
  while (attempts.size > maxAttempts) {
    let oldestKey;
    let oldestStartedAt = Infinity;
    for (const [key, attempt] of attempts) {
      if (key === protectKey) continue;
      if (attempt.startedAt < oldestStartedAt) {
        oldestKey = key;
        oldestStartedAt = attempt.startedAt;
      }
    }
    if (oldestKey === undefined) break;
    attempts.delete(oldestKey);
  }
}

/**
 * Флаги завершения invoke запуска.
 *
 * Таймаут завершает только ожидание UI: сам invoke не отменён и команда ещё
 * способна поздно стартовать. Успех и обычная ошибка — фактический ответ
 * службы, поэтому только они выставляют `invokeSettled`.
 *
 * @param {"success" | "error" | "timeout"} outcome
 * @returns {{ invokeWaitEnded: boolean, invokeSettled: boolean }}
 */
export function launchInvokeOutcomeFlags(outcome) {
  return {
    invokeWaitEnded: true,
    invokeSettled: outcome !== "timeout",
  };
}

/**
 * Классифицирует полученные итоги относительно одного запуска.
 *
 * Доказанно свой итог даёт только совпадение с независимым id ответа
 * запуска. Доказанно чужой — другой независимый id, известный чужой
 * владелец или фактически известный несовпадающий состав. Всё остальное
 * неотличимо: такой итог мог завершить собственный запуск, поэтому после
 * него текущий testing нельзя отменять как собственный.
 *
 * @param {object} input
 * @param {number | null} input.entryRunId
 * @param {string[] | null | undefined} [input.entrySelectedStrategyIds]
 * @param {number | null} [input.independentRunId]
 * @param {string[] | null} [input.contextSelectedStrategyIds]
 * @param {string[] | null} [input.launchCompositionIds]
 * @param {string[] | null} [input.manifestStrategyIds]
 * @param {Array<number | null>} [input.knownForeignRunIds]
 * @returns {"own" | "foreign" | "indistinguishable"}
 */
export function classifyLaunchResultsOwnership(input) {
  const entryRunId = input.entryRunId ?? null;
  const independentRunId = input.independentRunId ?? null;
  if (entryRunId !== null && independentRunId !== null) {
    return entryRunId === independentRunId ? "own" : "foreign";
  }
  const knownForeignRunIds = new Set(
    (input.knownForeignRunIds ?? []).filter((runId) => runId !== null),
  );
  if (entryRunId !== null && knownForeignRunIds.has(entryRunId)) {
    return "foreign";
  }
  const launchCompositionIds =
    input.launchCompositionIds ??
    knownStrategyCompositionIds(
      input.contextSelectedStrategyIds,
      input.manifestStrategyIds,
    );
  const entryCompositionIds = Array.isArray(input.entrySelectedStrategyIds)
    ? input.entrySelectedStrategyIds
    : null;
  if (
    launchCompositionIds &&
    entryCompositionIds?.length &&
    !exactKnownStrategyCompositionMatch(
      launchCompositionIds,
      entryCompositionIds,
    )
  ) {
    return "foreign";
  }
  return "indistinguishable";
}

/**
 * Были ли после начала запуска получены собственные или неотличимые итоги.
 *
 * Учитываются pending, deferred, принятые во время refresh и hard-drop
 * записи: вызывающий передаёт все ещё видимые записи, а факт hard-drop и
 * принятия уже удалённых записей хранит флагом контекста. Записи, полученные
 * до запуска, собственный прогон не завершали и доказательство не ломают.
 *
 * @template {{ testRunId: number | null, selectedStrategyIds?: string[] | null, receivedSeq?: number }} T
 * @param {Array<T | null | undefined>} entries
 * @param {object} input
 * @param {number} [input.launchReceiptSeq]
 * @param {number | null} [input.independentRunId]
 * @param {string[] | null} [input.contextSelectedStrategyIds]
 * @param {string[] | null} [input.launchCompositionIds]
 * @param {string[] | null} [input.manifestStrategyIds]
 * @param {Array<number | null>} [input.knownForeignRunIds]
 * @returns {boolean}
 */
export function hasOwnOrIndistinguishableLaunchResults(entries, input) {
  return entries.some((entry) => {
    if (!entry) return false;
    if (
      input.launchReceiptSeq !== undefined &&
      entry.receivedSeq !== undefined &&
      entry.receivedSeq <= input.launchReceiptSeq
    ) {
      return false;
    }
    return (
      classifyLaunchResultsOwnership({
        entryRunId: entry.testRunId ?? null,
        entrySelectedStrategyIds: entry.selectedStrategyIds,
        independentRunId: input.independentRunId,
        contextSelectedStrategyIds: input.contextSelectedStrategyIds,
        launchCompositionIds: input.launchCompositionIds,
        manifestStrategyIds: input.manifestStrategyIds,
        knownForeignRunIds: input.knownForeignRunIds,
      }) !== "foreign"
    );
  });
}

/**
 * Фиксирует дескриптор итога в момент получения события слушателем.
 *
 * Обработка очереди может отставать от получения: pending, deferred,
 * hard-drop и принятие во время refresh происходят позже, но факт уже
 * пришедшего собственного или неотличимого итога обязан блокировать
 * отмену и принятие текущего снимка до обработки. Дедупликация по
 * receivedSeq не даёт обработчику записать тот же итог второй раз.
 * Контекст, созданный после получения, вызывающий сюда не передаёт, а
 * receivedSeq не позже запуска собственный прогон не завершал.
 *
 * @param {Array<{ resultsReceiptSeqAtLaunch: number, receivedResults: Array<{ testRunId: number | null, selectedStrategyIds: string[] | null, receivedSeq: number }> }>} contexts
 * @param {{ testRunId: number | null, selectedStrategyIds?: string[] | null, receivedSeq: number }} entry
 * @returns {number} сколько контекстов получили новый дескриптор
 */
/** Сколько дескрипторов полученных итогов храним в одном контексте. */
export const MAX_RECEIVED_RESULT_DESCRIPTORS = 128;

/**
 * Ограничивает дескрипторы контекста без потери доказательства владения.
 *
 * Сначала вытесняются доказанно чужие записи и дубли собственного итога.
 * Если неотличимых записей всё равно слишком много, старейшие сворачиваются
 * в один неотличимый дескриптор без id: это консервативно блокирует
 * принятие и отмену снимка, но не позволяет принять или отменить чужой.
 *
 * @param {{ receivedResults: Array<{ testRunId: number | null, selectedStrategyIds: string[] | null, receivedSeq: number }>, independentTestRunId?: number | null, independentRunId?: number | null, launchCompositionIds?: string[] | null, knownForeignRunIds?: Array<number | null> }} context
 */
function pruneReceivedResultDescriptors(context) {
  const descriptors = context.receivedResults;
  if (!Array.isArray(descriptors) || descriptors.length <= MAX_RECEIVED_RESULT_DESCRIPTORS) return;
  const independentRunId = context.independentTestRunId ?? context.independentRunId ?? null;
  const ownershipOf = (/** @type {{ testRunId: number | null, selectedStrategyIds: string[] | null, receivedSeq: number }} */ descriptor) => classifyLaunchResultsOwnership({
    entryRunId: descriptor.testRunId ?? null,
    entrySelectedStrategyIds: descriptor.selectedStrategyIds,
    independentRunId,
    launchCompositionIds: context.launchCompositionIds ?? null,
    knownForeignRunIds: context.knownForeignRunIds ?? [],
  });
  for (let i = 0; i < descriptors.length && descriptors.length > MAX_RECEIVED_RESULT_DESCRIPTORS;) {
    if (ownershipOf(descriptors[i]) === "foreign") descriptors.splice(i, 1);
    else i += 1;
  }
  if (descriptors.length <= MAX_RECEIVED_RESULT_DESCRIPTORS) return;
  let keptOwn = false;
  for (let i = 0; i < descriptors.length && descriptors.length > MAX_RECEIVED_RESULT_DESCRIPTORS;) {
    if (ownershipOf(descriptors[i]) === "own") {
      if (keptOwn) descriptors.splice(i, 1);
      else { keptOwn = true; i += 1; }
    } else i += 1;
  }
  if (descriptors.length <= MAX_RECEIVED_RESULT_DESCRIPTORS) return;
  let keptNull = false;
  for (let i = 0; i < descriptors.length && descriptors.length > MAX_RECEIVED_RESULT_DESCRIPTORS;) {
    if (descriptors[i].testRunId === null) {
      if (keptNull) descriptors.splice(i, 1);
      else { keptNull = true; i += 1; }
    } else i += 1;
  }
  if (descriptors.length <= MAX_RECEIVED_RESULT_DESCRIPTORS) return;
  const removed = /** @type {Array<{ testRunId: number | null, selectedStrategyIds: string[] | null, receivedSeq: number }>} */ ([]);
  while (descriptors.length > MAX_RECEIVED_RESULT_DESCRIPTORS) {
    const index = descriptors.findIndex((descriptor) => ownershipOf(descriptor) === "indistinguishable");
    if (index < 0) break;
    removed.push(descriptors[index]);
    descriptors.splice(index, 1);
  }
  if (removed.length && !descriptors.some((descriptor) => ownershipOf(descriptor) === "own") && !descriptors.some((descriptor) => descriptor.testRunId === null)) {
    const first = removed[0];
    descriptors.unshift({
      testRunId: null,
      selectedStrategyIds: context.launchCompositionIds ? [...context.launchCompositionIds] : (first.selectedStrategyIds ? [...first.selectedStrategyIds] : null),
      receivedSeq: first.receivedSeq,
    });
    while (descriptors.length > MAX_RECEIVED_RESULT_DESCRIPTORS) descriptors.pop();
  }
}

/**
 * @param {Array<{ resultsReceiptSeqAtLaunch: number, receivedResults: Array<{ testRunId: number | null, selectedStrategyIds: string[] | null, receivedSeq: number }>, independentTestRunId?: number | null, launchCompositionIds?: string[] | null }>} contexts
 * @param {{ testRunId: number | null, selectedStrategyIds?: string[] | null, receivedSeq: number }} entry
 * @returns {number}
 */
export function noteLaunchResultsReceivedDescriptor(contexts, entry) {
  let added = 0;
  for (const context of contexts) {
    if (
      entry.receivedSeq <= context.resultsReceiptSeqAtLaunch ||
      context.receivedResults.some(
        (received) => received.receivedSeq === entry.receivedSeq,
      )
    ) {
      continue;
    }
    context.receivedResults.push({
      testRunId: entry.testRunId ?? null,
      selectedStrategyIds: entry.selectedStrategyIds
        ? [...entry.selectedStrategyIds]
        : null,
      receivedSeq: entry.receivedSeq,
    });
    pruneReceivedResultDescriptors(context);
    added += 1;
  }
  return added;
}

/**
 * Есть ли уже полученная, но ещё не обработанная отмена, которая могла
 * завершить именно этот запуск.
 *
 * Событие относится только к контекстам, существовавшим при получении:
 * запуск после получения отмены старого прогона ею не инвалидируется.
 * Доказанно чужая отмена (другой независимый id или известный чужой
 * владелец) владение не блокирует; остальные неотличимы от собственной.
 *
 * @param {Array<{ testRunId?: number | null, selectedStrategyIds?: string[] | null, contextTokens?: Set<number> | number[] }>} evidence
 * @param {object} input
 * @param {number} input.contextToken
 * @param {number | null} [input.independentRunId]
 * @param {string[] | null} [input.launchCompositionIds]
 * @param {Array<number | null>} [input.knownForeignRunIds]
 * @returns {boolean}
 */
export function hasUnprocessedLaunchCancellation(evidence, input) {
  return evidence.some((item) => {
    const tokens = item.contextTokens;
    const applies =
      tokens instanceof Set
        ? tokens.has(input.contextToken)
        : Array.isArray(tokens) && tokens.includes(input.contextToken);
    if (!applies || item.testRunId == null) return false;
    return (
      classifyLaunchResultsOwnership({
        entryRunId: item.testRunId,
        entrySelectedStrategyIds: item.selectedStrategyIds ?? null,
        independentRunId: input.independentRunId,
        launchCompositionIds: input.launchCompositionIds,
        knownForeignRunIds: input.knownForeignRunIds,
      }) !== "foreign"
    );
  });
}

/**
 * Есть ли уже полученное, но ещё не обработанное событие завершения или
 * отмены именно этого прогона. Такой снимок нельзя привязывать, принимать
 * или отменять как текущий до обработки очереди, даже если контекст
 * создан после получения события.
 *
 * @param {Array<{ kind?: string, testRunId?: number | null }>} evidence
 * @param {number | null} [runId]
 * @returns {boolean}
 */
export function hasUnprocessedDaemonEventForRunId(evidence, runId) {
  if (runId == null) return false;
  return evidence.some(
    (item) =>
      (item.kind === "results" || item.kind === "cancelled") &&
      item.testRunId === runId,
  );
}

/**
 * Есть ли уже полученная, но ещё не обработанная hard-инвалидация
 * (например, anticheat_detected) для контекста, существовавшего при
 * получении события. До обработки очереди она уже является
 * доказательством конфликта, хотя эпоха барьера ещё не поднята.
 *
 * @param {Array<{ reason?: string, contextTokens?: Set<number> | number[] }>} evidence
 * @param {number} contextToken
 * @param {string} [reason]
 * @returns {boolean}
 */
export function hasUnprocessedHardLaunchInvalidation(
  evidence,
  contextToken,
  reason,
) {
  return evidence.some((item) => {
    if (reason !== undefined && item.reason !== reason) return false;
    const tokens = item.contextTokens;
    return tokens instanceof Set
      ? tokens.has(contextToken)
      : Array.isArray(tokens) && tokens.includes(contextToken);
  });
}

/**
 * Scope события daemon: неразрешённые контексты плюс токены активного
 * снимка и текущего запуска независимо от resolved-состояния. Активный
 * прогон не должен выпадать из scope только потому, что его контекст уже
 * разрешён подтверждением testing.
 *
 * @param {Array<{ token?: number | null }>} contexts
 * @param {number | null | undefined} activeLaunchToken
 * @param {number | null | undefined} currentLaunchToken
 * @returns {Set<number>}
 */
export function captureDaemonEventContextTokens(contexts, activeLaunchToken, currentLaunchToken) {
  const tokens = new Set();
  for (const context of contexts ?? []) {
    if (context?.token != null) tokens.add(context.token);
  }
  if (activeLaunchToken != null) tokens.add(activeLaunchToken);
  if (currentLaunchToken != null) tokens.add(currentLaunchToken);
  return tokens;
}

/**
 * Состав отменённого прогона: зафиксированный при получении события важнее
 * пересчёта по текущему снимку. Пересчёт — только fallback, когда при
 * получении состав не был известен.
 *
 * @param {string[] | null | undefined} capturedCompositionIds
 * @param {string[] | null | undefined} snapshotCompositionIds
 * @returns {string[] | null}
 */
export function selectCancelledSnapshotComposition(capturedCompositionIds, snapshotCompositionIds) {
  if (Array.isArray(capturedCompositionIds) && capturedCompositionIds.length) return [...capturedCompositionIds];
  if (Array.isArray(snapshotCompositionIds) && snapshotCompositionIds.length) return [...snapshotCompositionIds];
  return null;
}

/** Сколько необработанных доказательств daemon храним без безопасной чистки. */
export const MAX_UNPROCESSED_DAEMON_EVIDENCE = 256;

/**
 * Безопасно ограничивает необработанные доказательства.
 *
 * Статусные доказательства вытесняются первыми: обработчик каждого события
 * всё равно держит свой объект evidence. Дубли hard-событий одной причины и
 * дубли терминальных событий одного прогона сворачиваются к свежим.
 * Уникальные терминальные доказательства не отбрасываются: их потеря
 * сломала бы доказательство владения, поэтому при патологическом потоке
 * уникальных событий граница честно остаётся мягкой.
 *
 * @template {{ kind?: string, reason?: string, testRunId?: number | null }} T
 * @param {T[]} evidence
 * @param {number} [maxEvidence]
 * @returns {T[]}
 */
export function pruneUnprocessedDaemonEvidence(evidence, maxEvidence = MAX_UNPROCESSED_DAEMON_EVIDENCE) {
  if (!Array.isArray(evidence) || evidence.length <= maxEvidence) return evidence;
  const result = [...evidence];
  const removeOldestWhere = (/** @type {(item: T, index: number) => boolean} */ predicate) => {
    const index = result.findIndex(predicate);
    if (index < 0) return false;
    result.splice(index, 1);
    return true;
  };
  while (result.length > maxEvidence && removeOldestWhere((item) => item.kind === "status")) {}
  while (result.length > maxEvidence) {
    const removed = removeOldestWhere((item, index) => item.kind === "hard" && result.some((later, laterIndex) => laterIndex > index && later.kind === "hard" && later.reason === item.reason));
    if (!removed) break;
  }
  while (result.length > maxEvidence) {
    const removed = removeOldestWhere((item, index) => (item.kind === "results" || item.kind === "cancelled") && item.testRunId != null && result.some((later, laterIndex) => laterIndex > index && later.kind === item.kind && later.testRunId === item.testRunId));
    if (!removed) break;
  }
  return result;
}

/**
 * Снимает доказательство только после фактического завершения фоновой
 * работы, ради которой оно удерживалось. Bounded-ожидание обработчика не
 * должно снимать hard-барьер раньше завершения refresh.
 *
 * @template T
 * @param {T | null | undefined} evidence
 * @param {Promise<unknown> | undefined} completion
 * @param {(evidence: T) => void} remove
 * @returns {Promise<void>}
 */
export function removeDaemonEvidenceAfter(evidence, completion, remove) {
  if (!evidence) return Promise.resolve();
  if (!completion) {
    remove(evidence);
    return Promise.resolve();
  }
  return Promise.resolve(completion).catch(() => {}).then(() => remove(evidence));
}

/**
 * Блокирует ли отложенный итог уже полученное терминальное событие или
 * pending-контекст, которому итог может принадлежать.
 *
 * Контекст блокирует только внутри своего окна неопределённости: пока
 * invoke не ответил или grace-период не истёк. После grace итог
 * переоценивается по снимку статуса, как и раньше.
 *
 * @param {{ testRunId: number | null, selectedStrategyIds?: string[] | null, receivedSeq?: number, barrierEpoch?: number }} entry
 * @param {Array<{ resolved?: boolean, uncertain?: boolean, uncertainUntil?: number, invokeSettled?: boolean, barrierEpoch?: number, resultsReceiptSeqAtLaunch?: number, independentRunId?: number | null, independentTestRunId?: number | null, launchCompositionIds?: string[] | null, knownForeignRunIds?: Array<number | null> }>} contexts
 * @param {Array<{ kind?: string, testRunId?: number | null }>} evidence
 * @param {number} [now]
 * @returns {boolean}
 */
export function isDeferredEntryBlockedByLaunchEvidence(entry, contexts, evidence, now = Date.now()) {
  if (!entry) return false;
  if (hasUnprocessedDaemonEventForRunId(evidence ?? [], entry.testRunId ?? null)) return true;
  return (contexts ?? []).some((context) => {
    if (!context || context.resolved) return false;
    if (entry.receivedSeq !== undefined && context.resultsReceiptSeqAtLaunch !== undefined && entry.receivedSeq <= context.resultsReceiptSeqAtLaunch) return false;
    if (entry.receivedSeq === undefined && entry.barrierEpoch !== undefined && context.barrierEpoch !== undefined && entry.barrierEpoch < context.barrierEpoch) return false;
    const ownership = classifyLaunchResultsOwnership({
      entryRunId: entry.testRunId ?? null,
      entrySelectedStrategyIds: entry.selectedStrategyIds,
      independentRunId: context.independentRunId ?? context.independentTestRunId ?? null,
      launchCompositionIds: context.launchCompositionIds ?? null,
      knownForeignRunIds: context.knownForeignRunIds ?? [],
    });
    if (ownership === "foreign") return false;
    const graceExpired = Number(context.uncertainUntil) > 0 && now >= Number(context.uncertainUntil);
    if (graceExpired) return false;
    return Boolean(context.uncertain || context.invokeSettled === false || isDeferredBlockedByLaunch({ barrierEpoch: entry.barrierEpoch ?? context.barrierEpoch ?? 0 }, [{ resolved: context.resolved ?? false, uncertain: context.uncertain ?? false, uncertainUntil: context.uncertainUntil ?? 0, barrierEpoch: context.barrierEpoch ?? 0 }], now));
  });
}

/**
 * Можно ли принять снимок как собственный неопределённый запуск.
 *
 * Совпадение независимого id доказывает идентичность снимка, но не
 * безопасность принятия поверх более нового теста или неоднозначного
 * hard-кандидата.
 *
 * @param {object} input
 * @param {boolean} [input.strictOwnershipProof]
 * @param {boolean} [input.ownOrIndistinguishableResultsReceived]
 * @param {boolean} [input.unprocessedCancellation]
 * @param {boolean} [input.hardInvalidated]
 * @param {boolean} [input.newerTestActive]
 * @param {boolean} [input.ambiguousHardCandidate]
 * @param {boolean} [input.activeSnapshotBelongsToOtherContext]
 * @returns {boolean}
 */
export function canAcceptUncertainLaunchSnapshot(input) {
  return Boolean(
    input.strictOwnershipProof &&
    !input.ownOrIndistinguishableResultsReceived &&
    !input.unprocessedCancellation &&
    !input.hardInvalidated &&
    !input.newerTestActive &&
    !input.ambiguousHardCandidate &&
    !input.activeSnapshotBelongsToOtherContext,
  );
}

/**
 * Решение по testing-снимку для hard-инвалидированного контекста.
 *
 * Поздно стартовавший собственный прогон отменяется только при строгом
 * доказательстве владения или как уже инвалидированный cleanup.
 * Сомнительный и внешний снимок сохраняется без привязки к старому
 * контексту; более новый тест старый контекст не трогает.
 *
 * @param {object} input
 * @param {boolean} input.hardInvalidated
 * @param {boolean} input.snapshotTesting
 * @param {boolean} [input.strictOwnershipProof]
 * @param {boolean} [input.snapshotInvalidated]
 * @param {boolean} [input.newerTestActive]
 * @param {boolean} [input.ambiguousHardCandidate]
 * @returns {"cancel" | "preserve" | "normal"}
 */
export function classifyHardInvalidatedLaunchSnapshot(input) {
  if (!input.hardInvalidated || !input.snapshotTesting) return "normal";
  if (input.newerTestActive || input.ambiguousHardCandidate) return "preserve";
  if (input.snapshotInvalidated || input.strictOwnershipProof) {
    return "cancel";
  }
  return "preserve";
}

/**
 * Сохранять ли testing при смене правил до свежего снимка статуса.
 *
 * Снимок без test_run_id не доказывает принадлежность закрываемому
 * локальному прогону даже при совпавшем составе, а при известном
 * несовпадающем составе доказанно внешний. Гасится только снимок,
 * доказанно принадлежащий закрываемому прогону, инвалидированный
 * cleanup или отсутствие testing; сомнительный переоценит refresh.
 *
 * @param {object} input
 * @param {boolean} input.snapshotTesting
 * @param {number | null} [input.snapshotRunId]
 * @param {number | null} [input.closingRunId]
 * @param {boolean} [input.provenOwnSnapshot]
 * @param {boolean} [input.snapshotInvalidated]
 * @param {string[] | null} [input.launchCompositionIds]
 * @param {string[] | null} [input.snapshotCompositionIds]
 * @param {boolean} [input.ambiguousHardCandidate]
 * @returns {boolean}
 */
export function shouldPreserveTestingOnRulesChange(input) {
  if (!input.snapshotTesting || input.snapshotInvalidated) return false;
  // Неоднозначный hard-кандидат делает снимок сомнительным даже при строгом
  // составе текущего контекста: сомнительный внешний testing сохраняется
  // до свежего refresh, а не гасится как доказанно собственный.
  if (input.ambiguousHardCandidate) return true;
  if (input.provenOwnSnapshot) return false;
  // Без независимого доказательства известный несовпадающий состав
  // доказывает внешний снимок даже при совпадении id с привязанным
  // reconcile именем закрываемого контекста.
  if (
    input.launchCompositionIds &&
    input.snapshotCompositionIds?.length &&
    !exactKnownStrategyCompositionMatch(
      input.launchCompositionIds,
      input.snapshotCompositionIds,
    )
  ) {
    return true;
  }
  const snapshotRunId = input.snapshotRunId ?? null;
  const closingRunId = input.closingRunId ?? null;
  if (
    snapshotRunId !== null &&
    closingRunId !== null &&
    snapshotRunId === closingRunId
  ) {
    return false;
  }
  return true;
}

/**
 * Может ли снимок принадлежать другому неотвеченному hard-контексту.
 *
 * Такой кандидат делает привязку и принятие снимка неоднозначными, даже
 * если состав совпадает с текущим контекстом: поздно стартовавший старый
 * прогон нельзя подписать именем нового. Независимый id текущего
 * контекста, совпавший со снимком, неоднозначность снимает; известный
 * несовпадающий состав кандидата её тоже снимает, если только снимок не
 * назван независимым id самого кандидата.
 *
 * @param {Array<{ token: number, resolved?: boolean, invokeSettled?: boolean, hardInvalidated?: boolean, independentRunId?: number | null, launchCompositionIds?: string[] | null, ownOrIndistinguishableResultsReceived?: boolean }>} candidates
 * @param {object} input
 * @param {number} input.contextToken
 * @param {number | null} [input.independentRunId]
 * @param {number | null} [input.snapshotRunId]
 * @param {string[] | null} [input.snapshotCompositionIds]
 * @returns {boolean}
 */
export function hasAmbiguousHardLaunchCandidate(candidates, input) {
  const independentRunId = input.independentRunId ?? null;
  const snapshotRunId = input.snapshotRunId ?? null;
  if (independentRunId !== null && snapshotRunId === independentRunId) {
    return false;
  }
  return candidates.some((candidate) => {
    if (
      candidate.token === input.contextToken ||
      candidate.resolved ||
      candidate.invokeSettled ||
      !candidate.hardInvalidated ||
      candidate.ownOrIndistinguishableResultsReceived
    ) {
      return false;
    }
    const candidateRunId = candidate.independentRunId ?? null;
    if (candidateRunId !== null && snapshotRunId === candidateRunId) {
      return true;
    }
    if (
      candidateRunId !== null &&
      snapshotRunId !== null &&
      candidateRunId !== snapshotRunId
    ) {
      return false;
    }
    if (
      candidate.launchCompositionIds &&
      input.snapshotCompositionIds?.length &&
      !exactKnownStrategyCompositionMatch(
        candidate.launchCompositionIds,
        input.snapshotCompositionIds,
      )
    ) {
      return false;
    }
    return true;
  });
}

/**
 * Строгое доказательство, что свежий testing-снимок принадлежит запуску.
 *
 * Независимый id ответа запуска, совпавший с id снимка, доказывает владение
 * сам. Во всех остальных случаях нужны свежий снимок, связь с контекстом,
 * отсутствие более нового теста и собственных/неотличимых итогов, а также
 * фактически известный точный состав с обеих сторон. Id, привязанный
 * reconcile к context/active snapshot во время refresh, в доказательство не
 * входит: он лишь называет снимок, но не отличает собственный прогон от
 * внешнего того же состава.
 *
 * @param {object} input
 * @param {number | null} [input.independentRunId]
 * @param {number | null} [input.snapshotRunId]
 * @param {string[] | null} [input.launchCompositionIds]
 * @param {string[] | null} [input.snapshotCompositionIds]
 * @param {boolean} [input.ownOrIndistinguishableResultsReceived]
 * @param {boolean} [input.newerTestActive]
 * @param {boolean} [input.snapshotTesting]
 * @param {boolean} [input.snapshotInvalidated]
 * @param {boolean} [input.freshSnapshot]
 * @param {boolean} [input.contextLinked]
 * @param {Array<number | null>} [input.knownForeignRunIds]
 * @returns {boolean}
 */
export function hasStrictLaunchSnapshotOwnershipProof(input) {
  const independentRunId = input.independentRunId ?? null;
  const snapshotRunId = input.snapshotRunId ?? null;
  const knownForeignRunIds = new Set(
    (input.knownForeignRunIds ?? []).filter((runId) => runId !== null),
  );
  if (
    !input.freshSnapshot ||
    !input.contextLinked ||
    input.snapshotTesting === false ||
    input.snapshotInvalidated ||
    (snapshotRunId !== null && knownForeignRunIds.has(snapshotRunId)) ||
    (independentRunId !== null &&
      snapshotRunId !== null &&
      independentRunId !== snapshotRunId)
  ) {
    return false;
  }
  // Совпадение с независимым id ответа запуска доказывает принадлежность
  // снимка даже на cleanup после итогов; принимать такой снимок как новый
  // тест вызывающие всё равно не должны при уже полученных результатах.
  if (independentRunId !== null && snapshotRunId === independentRunId) {
    return true;
  }
  if (
    input.newerTestActive ||
    input.ownOrIndistinguishableResultsReceived
  ) {
    return false;
  }
  return exactKnownStrategyCompositionMatch(
    input.launchCompositionIds,
    input.snapshotCompositionIds,
  );
}

/**
 * Доказательство владения текущим прогоном для поздней отмены, когда ответ
 * запуска не сообщил test_run_id.
 *
 * Совпадение состава само по себе ничего не доказывает: тот же состав мог
 * запустить внешний клиент. Отмена без id допустима только для запуска,
 * который daemon подтвердил успешным ответом, по свежему снимку статуса,
 * полученному уже после этого ответа, при фактически известном точном
 * составе и пока снимок прежних итогов или текущий контекст всё ещё связаны
 * именно с этим запуском. Собственные, deferred, hard-drop и принятые во
 * время refresh неотличимые итоги запрещают отмену: текущий testing может
 * быть следующим внешним прогоном. Снимок без test_run_id известный
 * contextRunId не подтверждает. Ошибка запуска принятым запуском не
 * считается.
 *
 * @param {object} input
 * @param {number | null} input.startedRunId
 * @param {number | null} [input.independentRunId]
 * @param {number | null} [input.contextRunId]
 * @param {number | null} [input.snapshotRunId]
 * @param {boolean} input.launchAccepted
 * @param {boolean} input.invokeSettled
 * @param {boolean} input.freshSnapshotAfterLaunchResponse
 * @param {boolean} input.snapshotTesting
 * @param {string[] | null} [input.launchCompositionIds]
 * @param {string[] | null} [input.snapshotCompositionIds]
 * @param {boolean} input.snapshotInvalidated
 * @param {boolean} input.newerTestActive
 * @param {boolean} [input.ownOrIndistinguishableResultsReceived]
 * @param {boolean} [input.ownResultsReceived] устаревший алиас того же запрета
 * @param {boolean} input.launchTokenIsActive
 * @param {boolean} input.activeSnapshotBelongsToContext
 * @param {boolean} input.currentContextIsContext
 * @param {boolean} [input.snapshotRunIdBoundDuringRefresh] не доказательство, только контекст решения
 * @param {Array<number | null>} [input.knownForeignRunIds]
 * @returns {boolean}
 */
export function canCancelLateLaunchWithoutRunId(input) {
  const independentRunId = input.independentRunId ?? null;
  const contextRunId = input.contextRunId ?? null;
  const snapshotRunId = input.snapshotRunId ?? null;
  if (input.startedRunId !== null || independentRunId !== null) return false;
  if (contextRunId !== null && snapshotRunId === null) return false;
  if (
    contextRunId !== null &&
    snapshotRunId !== null &&
    contextRunId !== snapshotRunId
  ) {
    return false;
  }
  const contextLinked =
    input.activeSnapshotBelongsToContext || input.currentContextIsContext;
  return Boolean(
    input.launchAccepted &&
      input.invokeSettled &&
      input.launchTokenIsActive &&
      contextLinked &&
      hasStrictLaunchSnapshotOwnershipProof({
        independentRunId,
        snapshotRunId,
        launchCompositionIds: input.launchCompositionIds,
        snapshotCompositionIds: input.snapshotCompositionIds,
        ownOrIndistinguishableResultsReceived: Boolean(
          input.ownOrIndistinguishableResultsReceived ||
            input.ownResultsReceived,
        ),
        newerTestActive: input.newerTestActive,
        snapshotTesting: input.snapshotTesting,
        snapshotInvalidated: input.snapshotInvalidated,
        freshSnapshot: input.freshSnapshotAfterLaunchResponse,
        contextLinked,
        knownForeignRunIds: input.knownForeignRunIds,
      }),
  );
}

/**
 * Решение монитора неопределённого запуска по свежему testing-снимку.
 *
 * Таймаут и потеря ответа владение не доказывают. При конфликте отменяется
 * только независимо известный собственный id либо снимок со строгим
 * доказательством владения; внешний или сомнительный снимок монитор не
 * отменяет, не инвалидирует и не принимает как собственный.
 *
 * @param {object} input
 * @param {boolean} input.snapshotTesting
 * @param {boolean} input.conflict
 * @param {number | null} [input.independentRunId]
 * @param {number | null} [input.snapshotRunId]
 * @param {string[] | null} [input.launchCompositionIds]
 * @param {string[] | null} [input.snapshotCompositionIds]
 * @param {boolean} [input.ownOrIndistinguishableResultsReceived]
 * @param {boolean} [input.unprocessedOwnOrIndistinguishableResultsReceived]
 * @param {boolean} [input.newerTestActive]
 * @param {boolean} [input.snapshotInvalidated]
 * @param {boolean} [input.freshSnapshot]
 * @param {boolean} [input.contextLinked]
 * @param {Array<number | null>} [input.knownForeignRunIds]
 * @param {boolean} [input.ambiguousHardCandidate]
 * @returns {"accept" | "cancel-independent" | "cancel-snapshot" | "wait"}
 */
export function classifyUncertainLaunchSnapshot(input) {
  if (!input.snapshotTesting) return "wait";
  // Итог уже получен слушателем, но ещё не обработан очередью:
  // инвалидация независимого id сейчас потеряла бы его до pending.
  // Монитор ждёт обработки; уже обработанный дескриптор точечную
  // отмену доказанно собственного id не блокирует.
  if (
    input.conflict &&
    input.unprocessedOwnOrIndistinguishableResultsReceived
  ) {
    return "wait";
  }
  if (input.conflict && (input.independentRunId ?? null) !== null) {
    return "cancel-independent";
  }
  // Принятие снимка запрещено поверх более нового теста и при неоднозначном
  // hard-кандидате даже при совпадении независимого id: идентичность
  // снимка ещё не означает, что его безопасно подписать этим контекстом.
  if (!input.conflict && (input.newerTestActive || input.ambiguousHardCandidate)) {
    return "wait";
  }
  if (input.ambiguousHardCandidate) return "wait";
  // Уже полученные собственные или неотличимые итоги означают, что снимок
  // может быть cleanup завершённого прогона или следующим внешним тестом:
  // без конфликта монитор его не принимает как новый собственный тест.
  if (!input.conflict && input.ownOrIndistinguishableResultsReceived) {
    return "wait";
  }
  if (!hasStrictLaunchSnapshotOwnershipProof(input)) return "wait";
  return input.conflict ? "cancel-snapshot" : "accept";
}

/**
 * Решение по detached late success.
 *
 * Известный id снимка при неизвестном id ответа принимается только при
 * фактически известном совпавшем составе и отсутствии собственных или
 * неотличимых итогов. Доказанно внешний снимок сохраняется как внешний;
 * сомнение не принимает чужой снимок и не перевооружает ожидание поверх него,
 * а оставляет контекст монитору.
 *
 * @param {object} input
 * @param {boolean} input.snapshotConfirmed
 * @param {boolean} input.snapshotTesting
 * @param {number | null} [input.startedRunId]
 * @param {number | null} [input.independentRunId]
 * @param {number | null} [input.snapshotRunId]
 * @param {string[] | null} [input.launchCompositionIds]
 * @param {string[] | null} [input.snapshotCompositionIds]
 * @param {boolean} [input.ownOrIndistinguishableResultsReceived]
 * @param {boolean} [input.newerTestActive]
 * @param {boolean} [input.snapshotInvalidated]
 * @param {boolean} [input.freshSnapshot]
 * @param {boolean} [input.contextLinked]
 * @param {Array<number | null>} [input.knownForeignRunIds]
 * @returns {"accept" | "keep-external" | "not-testing" | "uncertain"}
 */
export function classifyDetachedLaunchSnapshot(input) {
  if (!input.snapshotConfirmed) return "uncertain";
  if (!input.snapshotTesting) return "not-testing";
  if (input.newerTestActive) return "keep-external";
  const independentRunId =
    input.independentRunId ?? input.startedRunId ?? null;
  const snapshotRunId = input.snapshotRunId ?? null;
  if (
    input.ownOrIndistinguishableResultsReceived &&
    independentRunId !== null &&
    snapshotRunId === independentRunId
  ) {
    return "uncertain";
  }
  if (
    hasStrictLaunchSnapshotOwnershipProof({
      ...input,
      independentRunId,
      snapshotRunId,
    })
  ) {
    return "accept";
  }
  const knownForeignRunIds = new Set(
    (input.knownForeignRunIds ?? []).filter((runId) => runId !== null),
  );
  if (
    (independentRunId !== null &&
      snapshotRunId !== null &&
      independentRunId !== snapshotRunId) ||
    (snapshotRunId !== null && knownForeignRunIds.has(snapshotRunId)) ||
    (input.launchCompositionIds &&
      input.snapshotCompositionIds?.length &&
      !exactKnownStrategyCompositionMatch(
        input.launchCompositionIds,
        input.snapshotCompositionIds,
      )) ||
    (input.ownOrIndistinguishableResultsReceived && snapshotRunId !== null)
  ) {
    return "keep-external";
  }
  return "uncertain";
}

/**
 * Ответ службы не подтвердил запуск или был некорректным.
 *
 * Такой invalid-response сам по себе не доказывает владение текущим
 * testing-снимком: mismatch с внешним прогоном остаётся mismatch.
 *
 * @param {unknown} message
 * @returns {boolean}
 */
export function isInvalidLaunchResponseError(message) {
  const lowerMessage = String(message).toLowerCase();
  return (
    lowerMessage.includes("не подтвердила") ||
    lowerMessage.includes("некорректный")
  );
}

/**
 * Mismatch при ошибке запуска никогда не отменяет statusRunId.
 *
 * Точечно закрывается только независимо известный id собственного запуска,
 * если он отличается от доказанно внешнего текущего прогона.
 *
 * @param {object} input
 * @param {number | null} input.statusRunId
 * @param {number | null} [input.independentRunId]
 * @returns {number | null}
 */
export function launchErrorMismatchCancelRunId(input) {
  const independentRunId = input.independentRunId ?? null;
  return independentRunId !== null && independentRunId !== input.statusRunId
    ? independentRunId
    : null;
}

/**
 * Можно ли погасить UI testing после закрытия собственного запуска.
 *
 * Более новый или внешний testing, снимок другого известного прогона и
 * сомнительный снимок без id сохраняются до переоценки свежим статусом.
 * Погашается только отсутствие testing, инвалидированный снимок или cleanup
 * того же известного прогона.
 *
 * @param {object} input
 * @param {boolean} [input.newerTestActive]
 * @param {boolean} [input.activeSnapshotBelongsToOtherContext]
 * @param {boolean} [input.confirmedSnapshotTesting]
 * @param {number | null} [input.confirmedSnapshotRunId]
 * @param {number | null} [input.closingRunId]
 * @param {boolean} [input.confirmedSnapshotInvalidated]
 * @param {boolean} [input.confirmedSnapshotCompositionKnownMatch]
 * @param {boolean} [input.confirmedSnapshotBelongsToClosingContext]
 * @returns {boolean}
 */
export function shouldClearTestingAfterLaunchClosure(input) {
  if (input.newerTestActive || input.activeSnapshotBelongsToOtherContext) {
    return false;
  }
  if (input.confirmedSnapshotTesting && !input.confirmedSnapshotInvalidated) {
    const snapshotRunId = input.confirmedSnapshotRunId ?? null;
    const closingRunId = input.closingRunId ?? null;
    if (snapshotRunId !== null) return snapshotRunId === closingRunId;
    // Снимок без id гасится только как cleanup собственного контекста при
    // фактически известном совпавшем составе; неизвестный состав сохраняет
    // testing до свежего статуса.
    return Boolean(
      input.confirmedSnapshotBelongsToClosingContext &&
        input.confirmedSnapshotCompositionKnownMatch,
    );
  }
  return true;
}
