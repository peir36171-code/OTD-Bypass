/**
 * Слияние результатов теста стратегий.
 *
 * Полный тест заменяет набор целиком. Выборочная проверка обновляет только
 * выбранные стратегии и сохраняет прежние итоги остальных — в том числе
 * если служба перезапустилась и прислала только свежие результаты.
 * Результаты стратегий вне текущего манифеста не воскрешаются.
 *
 * @template {{ strategy_id: string }} T
 * @param {Record<string, T>} previous
 * @param {T[]} fresh
 * @param {string[] | null | undefined} selectedStrategyIds
 * @param {string[] | null | undefined} manifestStrategyIds
 * @returns {Record<string, T>}
 */
export function mergeTestResults(
  previous,
  fresh,
  selectedStrategyIds,
  manifestStrategyIds,
) {
  const allowed = manifestStrategyIds ? new Set(manifestStrategyIds) : null;
  /** @param {string} id */
  function isAllowed(id) {
    return !allowed || allowed.has(id);
  }

  if (!selectedStrategyIds) {
    return Object.fromEntries(
      fresh
        .filter((result) => isAllowed(result.strategy_id))
        .map((result) => [result.strategy_id, result]),
    );
  }

  const selected = new Set(selectedStrategyIds);
  /** @type {Record<string, T>} */
  const next = {};
  for (const [id, result] of Object.entries(previous)) {
    // Старый итог выбранной стратегии не должен пережить прогон, если свежий
    // результат по какой-то причине не пришёл.
    if (!selected.has(id) && isAllowed(id)) next[id] = result;
  }
  for (const result of fresh) {
    if (!isAllowed(result.strategy_id)) continue;
    // Свежий итог невыбранной стратегии не перезаписывает сохранённый:
    // daemon мог прислать устаревший слитый набор. Если сохранённого итога
    // нет, итог из слитого набора всё же принимаем, чтобы не терять данные
    // после перезапуска GUI или внешнего выборочного теста.
    if (selected.has(result.strategy_id) || !(result.strategy_id in next)) {
      next[result.strategy_id] = result;
    }
  }
  return next;
}

/**
 * Принимает завершённые итоги как прежние для уже идущего теста.
 *
 * `activeSelectedStrategyIds === undefined` означает, что активного теста
 * нет и принятый набор виден целиком. `null` — идёт полный тест, поэтому
 * промежуточный вид пуст. Для выборочного теста итоги вне выбранного набора
 * обновляются сразу, а итоги выбранных стратегий остаются только в снимке
 * прежних результатов: отмена активного теста восстановит их, успешное
 * завершение supersede-нет выбранные стратегии своими свежими результатами
 * при обычном слиянии поверх этого снимка.
 *
 * @template {{ strategy_id: string }} T
 * @param {Record<string, T>} previousResults
 * @param {T[]} fresh
 * @param {string[] | null | undefined} selectedStrategyIds
 * @param {string[] | null | undefined} activeSelectedStrategyIds
 * @param {string[] | null | undefined} manifestStrategyIds
 * @returns {{ previousResults: Record<string, T>, interimResults: Record<string, T> }}
 */
export function adoptCompletedTestResults(
  previousResults,
  fresh,
  selectedStrategyIds,
  activeSelectedStrategyIds,
  manifestStrategyIds,
) {
  const previous = mergeTestResults(
    previousResults,
    fresh,
    selectedStrategyIds,
    manifestStrategyIds,
  );
  let interim;
  if (activeSelectedStrategyIds === undefined) {
    interim = previous;
  } else if (activeSelectedStrategyIds === null) {
    interim = {};
  } else {
    const activeSelected = new Set(activeSelectedStrategyIds);
    interim = Object.fromEntries(
      Object.entries(previous).filter(([id]) => !activeSelected.has(id)),
    );
  }
  return { previousResults: previous, interimResults: interim };
}

/**
 * Тот же ли это набор результатов по составу и самим объектам итогов.
 * Фильтрация по неизменному манифесту создаёт новый объект записи, но не
 * должна считаться изменением результатов и ломать ревизию промежуточных
 * итогов идущего теста.
 *
 * @template T
 * @param {Record<string, T> | null | undefined} left
 * @param {Record<string, T> | null | undefined} right
 * @returns {boolean}
 */
export function sameTestResultRecord(left, right) {
  const leftRecord = left ?? {};
  const rightRecord = right ?? {};
  const leftKeys = Object.keys(leftRecord);
  if (leftKeys.length !== Object.keys(rightRecord).length) return false;
  return leftKeys.every(
    (key) =>
      Object.prototype.hasOwnProperty.call(rightRecord, key) &&
      leftRecord[key] === rightRecord[key],
  );
}

/**
 * Итоги именно одного прогона для уведомления: дубли схлопываются, чужие и
 * удалённые из манифеста стратегии не считаются, отсутствующие ожидаемые
 * стратегии возвращаются отдельно как не измеренные.
 *
 * @template {{ strategy_id: string }} T
 * @param {T[]} results
 * @param {string[] | null | undefined} selectedStrategyIds
 * @param {string[] | null | undefined} manifestStrategyIds
 * @returns {{ expectedIds: string[], results: T[], missingIds: string[] }}
 */
export function runResultSummary(results, selectedStrategyIds, manifestStrategyIds) {
  const manifest = manifestStrategyIds ? new Set(manifestStrategyIds) : null;
  const expectedSource = selectedStrategyIds ?? manifestStrategyIds ??
    results.map((result) => result.strategy_id);
  const expectedIds = [...new Set(expectedSource)].filter(
    (id) => !manifest || manifest.has(id),
  );
  const expected = new Set(expectedIds);
  const byId = new Map();
  for (const result of results) {
    if (expected.has(result.strategy_id)) byId.set(result.strategy_id, result);
  }
  return {
    expectedIds,
    results: expectedIds.flatMap((id) => {
      const result = byId.get(id);
      return result ? [result] : [];
    }),
    missingIds: expectedIds.filter((id) => !byId.has(id)),
  };
}

/**
 * Отображаемая классификация результата теста.
 *
 * `ok=false` вместе с `degraded_reason` — это не окончательный провал:
 * измерение было неполным (например, быстрый отбор не подтверждён полной
 * проверкой), поэтому такой результат выделяется в `unconfirmed` и не
 * смешивается с настоящим `failed` без `degraded_reason`. Invalid сильнее
 * остальных полей: недостоверное измерение нельзя показывать ни успехом,
 * ни провалом.
 *
 * @param {{ ok?: boolean, invalid_reason?: string | null, degraded_reason?: string | null } | undefined} result
 * @returns {"confirmed" | "degraded" | "unconfirmed" | "failed" | "invalid" | "unmeasured"}
 */
export function outcomeVerdict(result) {
  if (!result) return "unmeasured";
  if (result.invalid_reason) return "invalid";
  if (result.degraded_reason) return result.ok ? "degraded" : "unconfirmed";
  return result.ok ? "confirmed" : "failed";
}

/**
 * Короткая честная подпись группового результата с числом проб.
 *
 * Для карточки лучшей стратегии группы `bestMeasured` уточняет, что число
 * проб относится к лучшему измеренному результату, даже если имя стратегии
 * не показывается как победитель.
 *
 * @param {{ ok?: boolean, invalid_reason?: string | null, degraded_reason?: string | null, http_ok?: number, http_total?: number } | null | undefined} outcome
 * @param {boolean} [bestMeasured]
 * @returns {string}
 */
export function groupResultText(outcome, bestMeasured = false) {
  if (!outcome) return "нет проб";
  if (outcome.invalid_reason) return "не измерена";
  if (!(outcome.http_total ?? 0)) return "нет проб";
  const measured = `${outcome.http_ok ?? 0}/${outcome.http_total ?? 0} проб`;
  switch (outcomeVerdict(outcome)) {
    case "confirmed":
      return `прошла · ${measured}`;
    case "degraded":
      return `кандидат неполного измерения · ${measured}`;
    case "unconfirmed":
      return bestMeasured && !(outcome.http_ok ?? 0)
        ? `лучший неподтверждённый результат без успешных проб · ${measured}`
        : `не подтверждена · ${measured}`;
    case "failed":
      return bestMeasured
        ? `лучший измеренный результат не прошёл · ${measured}`
        : `не прошла · ${measured}`;
    case "invalid":
      return "не измерена";
    case "unmeasured":
      return "нет проб";
  }
}

/**
 * Групповой результат стратегии. Отсутствие группы означает, что для неё
 * не было HTTP-проб, а не провал группы.
 *
 * @template {{ group: string }} G
 * @param {{ groups?: G[] } | undefined} result
 * @param {string} group
 * @returns {G | undefined}
 */
export function groupOutcome(result, group) {
  return result?.groups?.find((item) => item.group === group);
}

/**
 * Лучший измеренный результат одной группы.
 *
 * Сначала достоверность: подтверждённый проход выше degraded-кандидата,
 * тот выше неподтверждённого результата, а измеренный провал ниже всех.
 * Внутри одного уровня решают доля успешных проб, счёт и приоритет
 * манифеста. Invalid и группы без HTTP-проб победителем не становятся:
 * недостоверное измерение нельзя выдавать за лучший результат.
 *
 * @template {{ id: string, priority: number }} S
 * @template {{ group: string, ok?: boolean, invalid_reason?: string | null, degraded_reason?: string | null, http_ok?: number, http_total?: number, score?: number }} G
 * @param {S[]} strategies
 * @param {Record<string, { invalid_reason?: string | null, groups?: G[] } | undefined>} results
 * @param {string} group
 * @returns {{ strategy: S, outcome: G } | null}
 */
export function bestGroupStrategy(strategies, results, group) {
  /** @param {G} outcome */
  const tier = (outcome) => {
    switch (outcomeVerdict(outcome)) {
      case "confirmed":
        return 3;
      case "degraded":
        return 2;
      case "unconfirmed":
        return 1;
      default:
        return 0;
    }
  };
  /** @param {G} outcome */
  const rate = (outcome) => {
    const total = outcome.http_total ?? 0;
    return total > 0 ? (outcome.http_ok ?? 0) / total : 0;
  };
  const candidates = strategies.flatMap((strategy) => {
    const result = results[strategy.id];
    // Общий invalid_reason обесценивает всё измерение стратегии, даже если
    // вложенная группа сама по себе выглядит confirmed или degraded.
    if (!result || result.invalid_reason) return [];
    const outcome = groupOutcome(result, group);
    if (!outcome || outcome.invalid_reason || !(outcome.http_total ?? 0)) {
      return [];
    }
    return [{ strategy, outcome }];
  });
  candidates.sort(
    (a, b) =>
      tier(b.outcome) - tier(a.outcome) ||
      rate(b.outcome) - rate(a.outcome) ||
      (b.outcome.score ?? 0) - (a.outcome.score ?? 0) ||
      a.strategy.priority - b.strategy.priority,
  );
  return candidates[0] ?? null;
}

/**
 * Как показать лучший групповой результат в карточке группы.
 *
 * Измеренный провал и неподтверждённый результат без единой успешной пробы
 * не называются победителем: стратегия скрывается, но сам результат и его
 * вердикт сохраняются для честной подписи.
 *
 * @template {{ id: string }} S
 * @template {{ ok?: boolean, invalid_reason?: string | null, degraded_reason?: string | null, http_ok?: number }} G
 * @param {{ strategy: S, outcome: G } | null} best
 * @returns {{ strategy: S | null, outcome: G | null, verdict: "confirmed" | "degraded" | "unconfirmed" | "failed" | "invalid" | "unmeasured" }}
 */
export function groupWinnerPresentation(best) {
  if (!best) {
    return { strategy: null, outcome: null, verdict: "unmeasured" };
  }
  const verdict = outcomeVerdict(best.outcome);
  const named =
    verdict !== "failed" &&
    (verdict !== "unconfirmed" || (best.outcome.http_ok ?? 0) > 0);
  return {
    strategy: named ? best.strategy : null,
    outcome: best.outcome,
    verdict,
  };
}

/**
 * Лучший неподтверждённый результат: сначала доля успешных HTTP-проб,
 * затем счёт, и только потом приоритет манифеста как тай-брейк. Первый
 * элемент манифеста сам по себе преимуществом не является.
 *
 * @template {{ id: string, priority: number }} S
 * @param {S[]} strategies
 * @param {Record<string, { ok?: boolean, invalid_reason?: string | null, degraded_reason?: string | null, http_ok?: number, http_total?: number, score?: number } | undefined>} results
 * @returns {S | null}
 */
export function bestUnconfirmedStrategy(strategies, results) {
  /** @param {{ http_ok?: number, http_total?: number } | undefined} result */
  const rate = (result) => {
    const total = result?.http_total ?? 0;
    return total > 0 ? (result?.http_ok ?? 0) / total : 0;
  };
  const candidates = strategies.filter(
    (strategy) => outcomeVerdict(results[strategy.id]) === "unconfirmed",
  );
  candidates.sort((a, b) => {
    const ra = results[a.id];
    const rb = results[b.id];
    return (
      rate(rb) - rate(ra) ||
      (rb?.score ?? 0) - (ra?.score ?? 0) ||
      a.priority - b.priority
    );
  });
  return candidates[0] ?? null;
}

/**
 * Группы адаптивного микса и состав, который отправляется службе.
 *
 * @typedef {"youtube_google" | "discord" | "general"} MixGroup
 * @typedef {{ youtube_google: string, discord: string, general: string }} MixStrategySelection
 * @typedef {{ group: string, strategy?: { id: string } | string | null, strategy_id?: string | null, verdict?: string }} MixGroupWinner
 */

/** @type {MixGroup[]} */
export const MIX_GROUPS = ["youtube_google", "discord", "general"];

/**
 * @param {unknown} id
 * @returns {id is string}
 */
function isNamedStrategyId(id) {
  return typeof id === "string" && id.trim().length > 0 && id.trim() === id;
}

/**
 * Названная стратегия победителя группы. Вердикт здесь не фильтрует:
 * degraded и unconfirmed с названной стратегией остаются кандидатами с
 * честной оговоркой в UI, а неназванный результат кандидатом не становится.
 *
 * @param {MixGroupWinner | null | undefined} winner
 * @returns {string | null}
 */
function winnerStrategyId(winner) {
  if (!winner) return null;
  const id =
    typeof winner.strategy === "string"
      ? winner.strategy
      : winner.strategy?.id ?? winner.strategy_id;
  return isNamedStrategyId(id) ? id : null;
}

/**
 * @param {MixGroupWinner[] | null | undefined} winners
 * @returns {Map<MixGroup, string>}
 */
function namedWinnerIds(winners) {
  /** @type {Map<MixGroup, string>} */
  const ids = new Map();
  for (const winner of winners ?? []) {
    if (!winner) continue;
    const group = /** @type {MixGroup} */ (winner.group);
    if (!MIX_GROUPS.includes(group) || ids.has(group)) continue;
    const id = winnerStrategyId(winner);
    if (id) ids.set(group, id);
  }
  return ids;
}

/**
 * Группы без названной стратегии. Принимает победителей групп либо готовый
 * (возможно, неполный) состав микса.
 *
 * @param {MixGroupWinner[] | Partial<MixStrategySelection> | null | undefined} source
 * @returns {MixGroup[]}
 */
export function missingMixGroups(source) {
  if (Array.isArray(source)) {
    const ids = namedWinnerIds(source);
    return MIX_GROUPS.filter((group) => !ids.has(group));
  }
  return MIX_GROUPS.filter((group) => !isNamedStrategyId(source?.[group]));
}

/**
 * Состав микса из победителей групп, сопоставленных по `winner.group`, а не
 * по позиции в массиве. Отсутствующая группа блокирует весь микс: стратегия
 * общих ресурсов или единый вердикт вместо неё не подставляются. Один и тот
 * же strategy id в разных группах разрешён.
 *
 * @param {MixGroupWinner[] | null | undefined} winners
 * @returns {MixStrategySelection | null}
 */
export function mixSelectionFromGroupWinners(winners) {
  const ids = namedWinnerIds(winners);
  const youtubeGoogle = ids.get("youtube_google");
  const discord = ids.get("discord");
  const general = ids.get("general");
  if (!youtubeGoogle || !discord || !general) return null;
  return {
    youtube_google: youtubeGoogle,
    discord,
    general,
  };
}

/**
 * Полный состав микса либо null, если хоть одна группа не названа.
 *
 * @param {Partial<MixStrategySelection> | null | undefined} selection
 * @returns {MixStrategySelection | null}
 */
function completeMixSelection(selection) {
  const youtubeGoogle = selection?.youtube_google;
  const discord = selection?.discord;
  const general = selection?.general;
  if (
    !isNamedStrategyId(youtubeGoogle) ||
    !isNamedStrategyId(discord) ||
    !isNamedStrategyId(general)
  ) {
    return null;
  }
  return { youtube_google: youtubeGoogle, discord, general };
}

/**
 * Полный ли состав микса: все три группы названы непустыми id.
 *
 * @param {Partial<MixStrategySelection> | null | undefined} selection
 * @returns {boolean}
 */
export function isCompleteMixSelection(selection) {
  return completeMixSelection(selection) !== null;
}

/**
 * Тот же ли это состав микса. Два отсутствующих состава равны; неполный
 * состав не равен даже самому себе как готовый микс.
 *
 * @param {Partial<MixStrategySelection> | null | undefined} left
 * @param {Partial<MixStrategySelection> | null | undefined} right
 * @returns {boolean}
 */
export function sameMixSelection(left, right) {
  if (!left && !right) return true;
  if (!left || !right) return false;
  return MIX_GROUPS.every((group) => {
    const id = left[group];
    return isNamedStrategyId(id) && id === right[group];
  });
}

/**
 * Нормализация режима из снимка службы. Адаптивный микс существует только
 * в протоколе 19+: снимок старой службы с такими полями не создаёт ни
 * фактический микс, ни основание инициализировать desired adaptive.
 *
 * @param {number} protocolVersion
 * @param {string | null | undefined} strategyMode
 * @param {Partial<MixStrategySelection> | null | undefined} mixSelection
 * @returns {{ strategyMode: "single" | "adaptive_mix", mixSelection: MixStrategySelection | null }}
 */
export function normalizeMixSnapshot(protocolVersion, strategyMode, mixSelection) {
  if (protocolVersion < 19 || strategyMode !== "adaptive_mix") {
    return { strategyMode: "single", mixSelection: null };
  }
  return {
    strategyMode: "adaptive_mix",
    mixSelection: completeMixSelection(mixSelection),
  };
}

/**
 * Кандидат микса: полный набор победителей групп, иначе сохранённый полный
 * состав, переданный вызывающим только для известного фактического микса.
 *
 * @param {MixGroupWinner[] | null | undefined} winners
 * @param {Partial<MixStrategySelection> | null | undefined} savedSelection
 * @returns {MixStrategySelection | null}
 */
export function mixCandidateFromWinnersOrSaved(winners, savedSelection) {
  const fromWinners = mixSelectionFromGroupWinners(winners);
  if (fromWinners) return fromWinners;
  return completeMixSelection(savedSelection);
}
