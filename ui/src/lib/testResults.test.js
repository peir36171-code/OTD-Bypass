// @ts-nocheck -- Node test-runner types are outside the browser tsconfig.
import assert from "node:assert/strict";
import test from "node:test";

import {
  adoptCompletedTestResults,
  bestGroupStrategy,
  bestUnconfirmedStrategy,
  groupOutcome,
  groupResultText,
  groupWinnerPresentation,
  isCompleteMixSelection,
  mergeTestResults,
  missingMixGroups,
  mixCandidateFromWinnersOrSaved,
  mixSelectionFromGroupWinners,
  normalizeMixSnapshot,
  outcomeVerdict,
  sameMixSelection,
  runResultSummary,
} from "./testResults.js";

const outcome = (strategy_id, score) => ({ strategy_id, score });

test("full test replaces previous results", () => {
  const previous = { a: outcome("a", 1), b: outcome("b", 2) };
  const fresh = [outcome("b", 20), outcome("c", 3)];

  assert.deepEqual(mergeTestResults(previous, fresh, null, ["a", "b", "c"]), {
    b: outcome("b", 20),
    c: outcome("c", 3),
  });
});

test("selective test preserves unselected results", () => {
  const previous = { a: outcome("a", 1), b: outcome("b", 2) };
  const fresh = [outcome("b", 20)];

  assert.deepEqual(mergeTestResults(previous, fresh, ["b"], ["a", "b"]), {
    a: outcome("a", 1),
    b: outcome("b", 20),
  });
});

test("foreign results adopted during a selective test update previous results", () => {
  const previous = { a: outcome("a", 1), b: outcome("b", 2), c: outcome("c", 3) };
  // Чужой выборочный прогон завершился во время нашего выборочного теста по b:
  // a обновляется сразу, b живёт только в снимке прежних результатов.
  const adopted = adoptCompletedTestResults(
    previous,
    [outcome("a", 10), outcome("b", 99)],
    ["a", "b"],
    ["b"],
    ["a", "b", "c"],
  );
  assert.deepEqual(adopted.previousResults, {
    a: outcome("a", 10),
    b: outcome("b", 99),
    c: outcome("c", 3),
  });
  assert.deepEqual(adopted.interimResults, {
    a: outcome("a", 10),
    c: outcome("c", 3),
  });
  // Успешное завершение нашего теста supersede-ит b своим свежим итогом, а
  // отмена восстановила бы adopted.previousResults с чужим b=99.
  assert.deepEqual(
    mergeTestResults(adopted.previousResults, [outcome("b", 20)], ["b"], ["a", "b", "c"]),
    { a: outcome("a", 10), b: outcome("b", 20), c: outcome("c", 3) },
  );
  // Полный активный тест: промежуточный вид пуст, прежний снимок обновлён.
  const adoptedDuringFull = adoptCompletedTestResults(
    previous,
    [outcome("a", 10)],
    ["a"],
    null,
    ["a", "b", "c"],
  );
  assert.deepEqual(adoptedDuringFull.interimResults, {});
  assert.deepEqual(adoptedDuringFull.previousResults.a, outcome("a", 10));
});

test("selective test does not resurrect stale or missing selected results", () => {
  const previous = {
    a: outcome("a", 1),
    b: outcome("b", 2),
    stale: outcome("stale", 9),
  };

  assert.deepEqual(mergeTestResults(previous, [], ["b"], ["a", "b"]), {
    a: outcome("a", 1),
  });
});

test("run summary deduplicates and counts missing selected results", () => {
  const summary = runResultSummary(
    [outcome("b", 1), outcome("b", 2), outcome("stale", 9)],
    ["b", "c", "stale"],
    ["a", "b", "c"],
  );

  assert.deepEqual(summary, {
    expectedIds: ["b", "c"],
    results: [outcome("b", 2)],
    missingIds: ["c"],
  });
});

test("run summary for a full test expects every manifest strategy", () => {
  const summary = runResultSummary([outcome("a", 1)], null, ["a", "b"]);

  assert.deepEqual(summary.expectedIds, ["a", "b"]);
  assert.deepEqual(summary.missingIds, ["b"]);
});

test("selective fresh result does not overwrite an unselected saved result", () => {
  const previous = { a: outcome("a", 1), b: outcome("b", 2) };
  const fresh = [outcome("a", 99), outcome("b", 20), outcome("c", 3)];

  assert.deepEqual(mergeTestResults(previous, fresh, ["b"], ["a", "b", "c"]), {
    a: outcome("a", 1),
    b: outcome("b", 20),
    c: outcome("c", 3),
  });
});

test("empty selective choice preserves previous results", () => {
  const previous = { a: outcome("a", 1), stale: outcome("stale", 9) };

  assert.deepEqual(mergeTestResults(previous, [outcome("b", 2)], [], ["a", "b"]), {
    a: outcome("a", 1),
    b: outcome("b", 2),
  });
  assert.deepEqual(runResultSummary([], [], ["a", "b"]), {
    expectedIds: [],
    results: [],
    missingIds: [],
  });
});

test("run summary tolerates missing manifest and duplicate manifest ids", () => {
  assert.deepEqual(runResultSummary([outcome("a", 1)], ["a", "b"], null), {
    expectedIds: ["a", "b"],
    results: [outcome("a", 1)],
    missingIds: ["b"],
  });
  assert.deepEqual(
    runResultSummary([outcome("a", 1)], null, ["a", "a", "b"]).expectedIds,
    ["a", "b"],
  );
});

test("deferred foreign results adopted before selective pending results survive unselected", () => {
  const previous = { a: outcome("a", 1), b: outcome("b", 2), c: outcome("c", 3) };
  // R2 завершился раньше и принят как прежний набор для выборочного R1 по b:
  // итоги R2 по a и c сохраняются, а b получает свежий итог R1.
  const adopted = adoptCompletedTestResults(
    previous,
    [outcome("a", 10), outcome("b", 99), outcome("c", 30)],
    null,
    ["b"],
    ["a", "b", "c"],
  );
  assert.deepEqual(
    mergeTestResults(adopted.previousResults, [outcome("b", 20)], ["b"], ["a", "b", "c"]),
    { a: outcome("a", 10), b: outcome("b", 20), c: outcome("c", 30) },
  );
  // Полный R1 по-прежнему supersede-ит весь набор, включая принятый R2.
  assert.deepEqual(
    mergeTestResults(
      adopted.previousResults,
      [outcome("a", 100), outcome("b", 200), outcome("c", 300)],
      null,
      ["a", "b", "c"],
    ),
    { a: outcome("a", 100), b: outcome("b", 200), c: outcome("c", 300) },
  );
});

test("outcome verdict separates unconfirmed screening from a real failure", () => {
  const screening = "screening measurement was not sequentially confirmed";
  assert.equal(outcomeVerdict({ ok: true }), "confirmed");
  assert.equal(
    outcomeVerdict({ ok: true, degraded_reason: screening }),
    "degraded",
  );
  assert.equal(
    outcomeVerdict({ ok: false, degraded_reason: screening }),
    "unconfirmed",
  );
  assert.equal(outcomeVerdict({ ok: false }), "failed");
  assert.equal(outcomeVerdict({ ok: false, degraded_reason: "" }), "failed");
  assert.equal(outcomeVerdict({ ok: false, degraded_reason: null }), "failed");
  // Invalid сильнее остальных полей, даже противоречивых ok/degraded.
  assert.equal(
    outcomeVerdict({
      ok: true,
      degraded_reason: screening,
      invalid_reason: "winws did not start",
    }),
    "invalid",
  );
  assert.equal(
    outcomeVerdict({ ok: false, invalid_reason: "cancelled" }),
    "invalid",
  );
  assert.equal(outcomeVerdict(undefined), "unmeasured");
});

test("best unconfirmed strategy is chosen by probe rate, then score", () => {
  const screening = "screening measurement was not sequentially confirmed";
  const strategies = [
    { id: "first", priority: 1 },
    { id: "best-rate", priority: 9 },
    { id: "same-rate-low-score", priority: 2 },
    { id: "confirmed", priority: 3 },
    { id: "failed", priority: 4 },
  ];
  const results = {
    // Первый в манифесте и с самым большим счётом, но доля проб ниже.
    first: {
      ok: false,
      degraded_reason: screening,
      http_ok: 8,
      http_total: 20,
      score: 900,
    },
    "best-rate": {
      ok: false,
      degraded_reason: screening,
      http_ok: 9,
      http_total: 20,
      score: 624,
    },
    "same-rate-low-score": {
      ok: false,
      degraded_reason: screening,
      http_ok: 9,
      http_total: 20,
      score: 100,
    },
    confirmed: { ok: true, http_ok: 20, http_total: 20, score: 1000 },
    failed: { ok: false, http_ok: 19, http_total: 20, score: 1000 },
  };
  assert.equal(bestUnconfirmedStrategy(strategies, results)?.id, "best-rate");
  assert.equal(bestUnconfirmedStrategy(strategies, {}), null);
  assert.equal(
    bestUnconfirmedStrategy(strategies, {
      confirmed: results.confirmed,
      failed: results.failed,
    }),
    null,
  );
});

test("group outcome is selected by group and absence is not a failure", () => {
  const result = {
    groups: [{ group: "discord", ok: true, http_ok: 3, http_total: 4 }],
  };
  assert.equal(groupOutcome(result, "discord")?.http_ok, 3);
  assert.equal(groupOutcome(result, "general"), undefined);
  assert.equal(groupOutcome(undefined, "discord"), undefined);
});

test("best group strategy prefers confirmed results and ignores invalid measurements", () => {
  const strategies = [
    { id: "degraded", priority: 1 },
    { id: "confirmed-low", priority: 2 },
    { id: "confirmed-best", priority: 9 },
    { id: "invalid", priority: 1 },
    { id: "empty", priority: 1 },
  ];
  const results = {
    degraded: {
      groups: [
        {
          group: "discord",
          ok: true,
          degraded_reason: "screening measurement was not sequentially confirmed",
          http_ok: 10,
          http_total: 10,
          score: 1000,
        },
      ],
    },
    "confirmed-low": {
      groups: [
        { group: "discord", ok: true, http_ok: 5, http_total: 10, score: 900 },
      ],
    },
    "confirmed-best": {
      groups: [
        { group: "discord", ok: true, http_ok: 8, http_total: 10, score: 100 },
      ],
    },
    invalid: {
      groups: [
        {
          group: "discord",
          ok: true,
          invalid_reason: "winws did not start",
          http_ok: 10,
          http_total: 10,
          score: 1000,
        },
      ],
    },
    empty: {
      groups: [
        { group: "discord", ok: true, http_ok: 0, http_total: 0, score: 1000 },
      ],
    },
  };
  assert.equal(
    bestGroupStrategy(strategies, results, "discord")?.strategy.id,
    "confirmed-best",
  );
  assert.equal(bestGroupStrategy(strategies, results, "general"), null);
});

test("best group strategy returns the best measured failure when nobody passed", () => {
  const strategies = [
    { id: "a", priority: 1 },
    { id: "b", priority: 2 },
  ];
  const results = {
    a: {
      groups: [
        { group: "general", ok: false, http_ok: 2, http_total: 10, score: 500 },
      ],
    },
    b: {
      groups: [
        { group: "general", ok: false, http_ok: 4, http_total: 10, score: 100 },
      ],
    },
  };
  const best = bestGroupStrategy(strategies, results, "general");
  assert.equal(best?.strategy.id, "b");
  assert.equal(best?.outcome.ok, false);
});

test("best group strategy keeps degraded above unconfirmed above failed", () => {
  const strategies = [
    { id: "failed", priority: 1 },
    { id: "unconfirmed", priority: 2 },
    { id: "degraded", priority: 3 },
  ];
  const results = {
    failed: {
      groups: [
        { group: "discord", ok: false, http_ok: 10, http_total: 10, score: 1000 },
      ],
    },
    unconfirmed: {
      groups: [
        {
          group: "discord",
          ok: false,
          degraded_reason: "screening measurement was not sequentially confirmed",
          http_ok: 10,
          http_total: 10,
          score: 1000,
        },
      ],
    },
    degraded: {
      groups: [
        {
          group: "discord",
          ok: true,
          degraded_reason: "measurement was incomplete",
          http_ok: 1,
          http_total: 10,
          score: 1,
        },
      ],
    },
  };
  assert.equal(
    bestGroupStrategy(strategies, results, "discord")?.strategy.id,
    "degraded",
  );
  assert.equal(
    bestGroupStrategy(strategies.slice(0, 2), results, "discord")?.strategy.id,
    "unconfirmed",
  );
  assert.equal(
    bestGroupStrategy(strategies.slice(0, 1), results, "discord")?.strategy.id,
    "failed",
  );
});

test("group winner presentation hides failed and zero-probe unconfirmed strategies", () => {
  const failedOutcome = { ok: false, http_ok: 4, http_total: 10 };
  assert.deepEqual(
    groupWinnerPresentation({
      strategy: { id: "failed" },
      outcome: failedOutcome,
    }),
    { strategy: null, outcome: failedOutcome, verdict: "failed" },
  );

  const unconfirmedOutcome = {
    ok: false,
    degraded_reason: "screening measurement was not sequentially confirmed",
    http_ok: 0,
    http_total: 10,
  };
  assert.deepEqual(
    groupWinnerPresentation({
      strategy: { id: "unconfirmed" },
      outcome: unconfirmedOutcome,
    }),
    { strategy: null, outcome: unconfirmedOutcome, verdict: "unconfirmed" },
  );

  const candidateOutcome = { ...unconfirmedOutcome, http_ok: 1 };
  assert.deepEqual(
    groupWinnerPresentation({
      strategy: { id: "candidate" },
      outcome: candidateOutcome,
    }),
    {
      strategy: { id: "candidate" },
      outcome: candidateOutcome,
      verdict: "unconfirmed",
    },
  );
});

test("group result text is honest about empty and unnamed best results", () => {
  assert.equal(groupResultText(null), "нет проб");
  assert.equal(
    groupResultText({ ok: true, http_ok: 0, http_total: 0 }),
    "нет проб",
  );
  assert.equal(
    groupResultText({
      ok: true,
      invalid_reason: "winws did not start",
      http_ok: 0,
      http_total: 0,
    }),
    "не измерена",
  );
  assert.equal(
    groupResultText({ ok: false, http_ok: 4, http_total: 10 }, true),
    "лучший измеренный результат не прошёл · 4/10 проб",
  );
  assert.equal(
    groupResultText(
      {
        ok: false,
        degraded_reason: "screening measurement was not sequentially confirmed",
        http_ok: 0,
        http_total: 10,
      },
      true,
    ),
    "лучший неподтверждённый результат без успешных проб · 0/10 проб",
  );
  assert.equal(
    groupResultText({ ok: true, http_ok: 8, http_total: 10 }),
    "прошла · 8/10 проб",
  );
});

const groupWinner = (group, id, verdict = "confirmed") => ({
  group,
  strategy: id ? { id } : null,
  verdict,
});

test("mix selection is built from group winners by group, not by position", () => {
  const winners = [
    groupWinner("general", "general-best"),
    groupWinner("youtube_google", "video-best"),
    groupWinner("discord", "discord-best"),
  ];

  assert.deepEqual(mixSelectionFromGroupWinners(winners), {
    youtube_google: "video-best",
    discord: "discord-best",
    general: "general-best",
  });
  assert.deepEqual(missingMixGroups(winners), []);
});

test("a group without a named strategy blocks the whole mix", () => {
  const winners = [
    groupWinner("youtube_google", "video-best"),
    groupWinner("discord", null, "failed"),
    groupWinner("general", "general-best"),
  ];

  // Стратегия общих ресурсов не подставляется вместо отсутствующей группы.
  assert.equal(mixSelectionFromGroupWinners(winners), null);
  assert.deepEqual(missingMixGroups(winners), ["discord"]);
  assert.deepEqual(missingMixGroups([]), [
    "youtube_google",
    "discord",
    "general",
  ]);
  assert.deepEqual(missingMixGroups(null), [
    "youtube_google",
    "discord",
    "general",
  ]);
});

test("the same strategy id may serve several mix groups", () => {
  const winners = [
    groupWinner("youtube_google", "shared"),
    groupWinner("discord", "shared"),
    groupWinner("general", "shared"),
  ];

  assert.deepEqual(mixSelectionFromGroupWinners(winners), {
    youtube_google: "shared",
    discord: "shared",
    general: "shared",
  });
});

test("degraded and unconfirmed named winners stay mix candidates", () => {
  const winners = [
    groupWinner("youtube_google", "video-candidate", "degraded"),
    groupWinner("discord", "discord-candidate", "unconfirmed"),
    groupWinner("general", "general-best", "confirmed"),
  ];

  assert.deepEqual(mixSelectionFromGroupWinners(winners), {
    youtube_google: "video-candidate",
    discord: "discord-candidate",
    general: "general-best",
  });
  // А неназванный unconfirmed-результат кандидатом не становится.
  assert.equal(
    mixSelectionFromGroupWinners([
      groupWinner("youtube_google", "video-best"),
      groupWinner("discord", null, "unconfirmed"),
      groupWinner("general", "general-best"),
    ]),
    null,
  );
});

test("mix selections compare by all three groups", () => {
  const selection = {
    youtube_google: "video",
    discord: "discord",
    general: "general",
  };

  assert.equal(
    sameMixSelection(selection, {
      general: "general",
      discord: "discord",
      youtube_google: "video",
    }),
    true,
  );
  assert.equal(
    sameMixSelection(selection, { ...selection, discord: "other" }),
    false,
  );
  assert.equal(sameMixSelection(null, undefined), true);
  assert.equal(sameMixSelection(selection, null), false);
  assert.equal(sameMixSelection(null, selection), false);
  assert.equal(
    sameMixSelection(
      { youtube_google: "video", discord: "", general: "general" },
      { youtube_google: "video", discord: "", general: "general" },
    ),
    false,
  );
  assert.deepEqual(missingMixGroups({ youtube_google: "video" }), [
    "discord",
    "general",
  ]);
});

test("best group strategy excludes a result with an overall invalid reason", () => {
  const strategies = [
    { id: "invalid-best", priority: 1 },
    { id: "confirmed", priority: 2 },
  ];
  const results = {
    "invalid-best": {
      invalid_reason: "winws did not start",
      groups: [
        { group: "discord", ok: true, http_ok: 10, http_total: 10, score: 1000 },
      ],
    },
    confirmed: {
      groups: [
        { group: "discord", ok: true, http_ok: 8, http_total: 10, score: 100 },
      ],
    },
  };

  assert.equal(
    bestGroupStrategy(strategies, results, "discord")?.strategy.id,
    "confirmed",
  );
});

test("empty and whitespace strategy ids do not complete a mix", () => {
  assert.equal(
    isCompleteMixSelection({
      youtube_google: "video",
      discord: "   ",
      general: "general",
    }),
    false,
  );
  assert.equal(
    isCompleteMixSelection({
      youtube_google: "video",
      discord: "",
      general: "general",
    }),
    false,
  );
  assert.equal(
    isCompleteMixSelection({
      youtube_google: " video",
      discord: "discord",
      general: "general",
    }),
    false,
  );
  assert.deepEqual(
    missingMixGroups({ youtube_google: "video", discord: "  ", general: "general" }),
    ["discord"],
  );
  assert.equal(
    mixSelectionFromGroupWinners([
      groupWinner("youtube_google", "video"),
      groupWinner("discord", "   "),
      groupWinner("general", "general"),
    ]),
    null,
  );
});

test("saved mix selection is only a fallback for an incomplete winner set", () => {
  const saved = {
    youtube_google: "saved-video",
    discord: "saved-discord",
    general: "saved-general",
  };
  const incompleteWinners = [
    groupWinner("youtube_google", "video"),
    groupWinner("discord", null, "failed"),
    groupWinner("general", "general"),
  ];
  const completeWinners = [
    groupWinner("youtube_google", "video"),
    groupWinner("discord", "discord"),
    groupWinner("general", "general"),
  ];

  assert.deepEqual(mixCandidateFromWinnersOrSaved(incompleteWinners, saved), saved);
  assert.deepEqual(mixCandidateFromWinnersOrSaved(completeWinners, saved), {
    youtube_google: "video",
    discord: "discord",
    general: "general",
  });
  assert.equal(
    mixCandidateFromWinnersOrSaved(incompleteWinners, {
      ...saved,
      discord: " ",
    }),
    null,
  );
});

test("mix snapshot normalization ignores adaptive fields before protocol 19", () => {
  const selection = {
    youtube_google: "video",
    discord: "discord",
    general: "general",
  };

  assert.deepEqual(normalizeMixSnapshot(18, "adaptive_mix", selection), {
    strategyMode: "single",
    mixSelection: null,
  });
  assert.deepEqual(normalizeMixSnapshot(19, "adaptive_mix", selection), {
    strategyMode: "adaptive_mix",
    mixSelection: selection,
  });
  assert.deepEqual(
    normalizeMixSnapshot(19, "adaptive_mix", { youtube_google: "video" }),
    { strategyMode: "adaptive_mix", mixSelection: null },
  );
  assert.deepEqual(normalizeMixSnapshot(19, "single", selection), {
    strategyMode: "single",
    mixSelection: null,
  });
});
