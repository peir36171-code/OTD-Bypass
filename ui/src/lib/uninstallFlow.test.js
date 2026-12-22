// @ts-nocheck -- Node test-runner types are outside the browser tsconfig.
import assert from "node:assert/strict";
import test from "node:test";

import {
  acquireUninstallFlow,
  cancelUninstallFlowPreparation,
  createUninstallFlowGate,
  finishUninstallFlow,
  isUninstallFlowOwner,
  markUninstallFlowStarted,
} from "./uninstallFlow.js";

test("uninstall reserve has a single owner", () => {
  const gate = createUninstallFlowGate();
  const token = acquireUninstallFlow(gate);
  assert.notEqual(token, null);
  // Второй поток резерв не получает, пока первый не завершён.
  assert.equal(acquireUninstallFlow(gate), null);
  assert.equal(isUninstallFlowOwner(gate, token), true);
  assert.equal(isUninstallFlowOwner(gate, token + 1), false);
  // Чужой токен не снимает резерв и не завершает поток.
  assert.equal(cancelUninstallFlowPreparation(gate, token + 1), false);
  assert.equal(finishUninstallFlow(gate, token + 1), null);
  assert.equal(isUninstallFlowOwner(gate, token), true);
  // Владелец снимает резерв подготовки; следующий резерв — с новым токеном,
  // и старый токен его уже не трогает.
  assert.equal(cancelUninstallFlowPreparation(gate, token), true);
  const nextToken = acquireUninstallFlow(gate);
  assert.notEqual(nextToken, token);
  assert.equal(cancelUninstallFlowPreparation(gate, token), false);
  assert.equal(finishUninstallFlow(gate, token), null);
  assert.equal(isUninstallFlowOwner(gate, nextToken), true);
});

test("started uninstall is released only by finishing the flow", () => {
  const gate = createUninstallFlowGate();
  const token = acquireUninstallFlow(gate);
  assert.equal(markUninstallFlowStarted(gate, token + 1), false);
  assert.equal(markUninstallFlowStarted(gate, token), true);
  // После старта удаления отмена подготовки резерв не снимает: busy держится
  // до завершения потока владельцем, включая восстановление автозапуска.
  assert.equal(cancelUninstallFlowPreparation(gate, token), false);
  assert.equal(acquireUninstallFlow(gate), null);
  assert.deepEqual(finishUninstallFlow(gate, token), { endDestructive: true });
  assert.notEqual(acquireUninstallFlow(gate), null);
});

test("finishing during preparation does not end a destructive operation", () => {
  const gate = createUninstallFlowGate();
  const token = acquireUninstallFlow(gate);
  // Удаление не начиналось (например, старая служба): разрушающая операция
  // не открывалась, закрывать нечего.
  assert.deepEqual(finishUninstallFlow(gate, token), { endDestructive: false });
});
