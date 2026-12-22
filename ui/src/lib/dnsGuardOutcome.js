/**
 * Чистые решения о том, можно ли показывать успех DNS Guard.
 *
 * Неполный снимок и любое unknown-состояние fail-closed: healthy proxy сам
 * по себе не доказывает, что фактический DNS и настройки подтверждены.
 *
 * @typedef {object} DnsGuardSnapshot
 * @property {unknown} applied
 * @property {unknown} state_unknown
 * @property {unknown} settings_unknown
 * @property {unknown} settings_diverged
 * @property {unknown} proxy_health
 * @property {unknown} [backup_unknown]
 * @property {unknown} [loopback_origin_unknown]
 */

/**
 * @typedef {object} DnsGuardStateEventOutcome
 * @property {"success" | "warning" | "info" | "none"} kind
 * @property {"unknown" | "settings_diverged" | "backup_unknown" | "proxy_warning" | "proxy_recovered" | "applied" | "applied_unhealthy" | "disabled" | "none"} reason
 */

/**
 * @param {DnsGuardSnapshot | null | undefined} snapshot
 * @returns {boolean}
 */
export function isDnsGuardSnapshotUnknown(snapshot) {
  return (
    !snapshot ||
    typeof snapshot.applied !== "boolean" ||
    snapshot.state_unknown !== false ||
    snapshot.settings_unknown !== false ||
    snapshot.loopback_origin_unknown === true
  );
}

/**
 * @param {DnsGuardSnapshot | null | undefined} snapshot
 * @returns {"success" | "unknown" | "warning"}
 */
export function dnsGuardEnableOutcome(snapshot) {
  if (!snapshot || isDnsGuardSnapshotUnknown(snapshot)) return "unknown";
  return snapshot.applied === true &&
    snapshot.proxy_health === "healthy" &&
    snapshot.settings_diverged === false
    ? "success"
    : "warning";
}

/**
 * Решение о toast для события состояния DNS Guard.
 *
 * Уже известное расхождение настроек не должно «расходоваться» первым
 * предупреждением: последующий переход proxy в healthy или applied
 * false -> true всё равно не является success, пока settings_unknown или
 * settings_diverged не равны явному false. Тот же гейт применяется к
 * неполному снимку и state_unknown.
 *
 * @param {DnsGuardSnapshot | null | undefined} previous
 * @param {DnsGuardSnapshot | null | undefined} snapshot
 * @returns {DnsGuardStateEventOutcome}
 */
export function dnsGuardStateEventOutcome(previous, snapshot) {
  const appliedChanged =
    typeof previous?.applied === "boolean" &&
    previous.applied !== snapshot?.applied;
  const proxyRecovered =
    snapshot?.applied === true &&
    snapshot.proxy_health === "healthy" &&
    (previous?.proxy_health === "unhealthy" ||
      previous?.proxy_health === "degraded" ||
      previous?.proxy_health === "unknown");
  const successCandidate =
    proxyRecovered || (appliedChanged && snapshot?.applied === true);

  if (!snapshot || isDnsGuardSnapshotUnknown(snapshot)) {
    const becameUnknown =
      typeof previous?.applied === "boolean" &&
      previous.state_unknown === false &&
      previous.settings_unknown === false;
    return successCandidate || becameUnknown
      ? { kind: "warning", reason: "unknown" }
      : { kind: "none", reason: "unknown" };
  }

  if (snapshot.settings_diverged !== false) {
    return previous?.settings_diverged !== true ||
      successCandidate ||
      appliedChanged
      ? { kind: "warning", reason: "settings_diverged" }
      : { kind: "none", reason: "settings_diverged" };
  }

  if (
    snapshot.applied === true &&
    snapshot.backup_unknown === true &&
    previous?.backup_unknown !== true
  ) {
    return { kind: "warning", reason: "backup_unknown" };
  }

  if (
    snapshot.applied === true &&
    (snapshot.proxy_health === "unhealthy" ||
      snapshot.proxy_health === "degraded") &&
    previous?.proxy_health !== snapshot.proxy_health
  ) {
    return { kind: "warning", reason: "proxy_warning" };
  }

  if (proxyRecovered) {
    return dnsGuardEnableOutcome(snapshot) === "success"
      ? { kind: "success", reason: "proxy_recovered" }
      : { kind: "warning", reason: "unknown" };
  }

  if (appliedChanged) {
    if (snapshot.applied === false) {
      return { kind: "info", reason: "disabled" };
    }
    return dnsGuardEnableOutcome(snapshot) === "success"
      ? { kind: "success", reason: "applied" }
      : { kind: "warning", reason: "applied_unhealthy" };
  }

  return { kind: "none", reason: "none" };
}
