/**
 * Чистая модель владения потоком удаления приложения.
 *
 * Резерв выдаётся с токеном владельца и держится от подготовки через само
 * удаление до полного завершения восстановления автозапуска. Снять резерв
 * или завершить поток может только владелец: завершение первого потока не
 * снимает резерв второго, а пересозданный экран настроек видит занятость
 * через флаги store, синхронизированные с этой моделью.
 *
 * @typedef {object} UninstallFlowGate
 * @property {number | null} owner
 * @property {number} nextToken
 * @property {"preparing" | "uninstalling" | null} phase
 * @property {boolean} destructiveActive
 */

/** @returns {UninstallFlowGate} */
export function createUninstallFlowGate() {
  return { owner: null, nextToken: 0, phase: null, destructiveActive: false };
}

/**
 * Выдаёт резерв удаления. Пока владелец есть, второй резерв не выдаётся.
 *
 * @param {UninstallFlowGate} gate
 * @returns {number | null} токен владельца или null, если поток уже идёт
 */
export function acquireUninstallFlow(gate) {
  if (gate.owner !== null) return null;
  gate.nextToken += 1;
  gate.owner = gate.nextToken;
  gate.phase = "preparing";
  gate.destructiveActive = false;
  return gate.owner;
}

/**
 * @param {UninstallFlowGate} gate
 * @param {number | null | undefined} token
 * @returns {boolean}
 */
export function isUninstallFlowOwner(gate, token) {
  return token !== null && token !== undefined && gate.owner === token;
}

/**
 * Подготовка перешла в само удаление: с этого момента разрушающая операция
 * считается активной до завершения потока владельцем, включая восстановление
 * автозапуска после неудачного удаления.
 *
 * @param {UninstallFlowGate} gate
 * @param {number | null | undefined} token
 * @returns {boolean}
 */
export function markUninstallFlowStarted(gate, token) {
  if (!isUninstallFlowOwner(gate, token) || gate.phase !== "preparing") {
    return false;
  }
  gate.phase = "uninstalling";
  gate.destructiveActive = true;
  return true;
}

/**
 * Снимает резерв, не дошедший до удаления. Только свой токен и только фаза
 * подготовки: после старта удаления резерв снимает завершение потока.
 *
 * @param {UninstallFlowGate} gate
 * @param {number | null | undefined} token
 * @returns {boolean}
 */
export function cancelUninstallFlowPreparation(gate, token) {
  if (!isUninstallFlowOwner(gate, token) || gate.phase !== "preparing") {
    return false;
  }
  gate.owner = null;
  gate.phase = null;
  gate.destructiveActive = false;
  return true;
}

/**
 * Завершает поток владельца после удаления и восстановления автозапуска.
 *
 * @param {UninstallFlowGate} gate
 * @param {number | null | undefined} token
 * @returns {{ endDestructive: boolean } | null} null, если токен не владельца;
 *   endDestructive — нужно ли закрыть счётчик разрушающих операций
 */
export function finishUninstallFlow(gate, token) {
  if (!isUninstallFlowOwner(gate, token)) return null;
  const endDestructive = gate.destructiveActive;
  gate.owner = null;
  gate.phase = null;
  gate.destructiveActive = false;
  return { endDestructive };
}
