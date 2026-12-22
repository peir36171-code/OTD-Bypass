// @ts-nocheck -- Node test-runner types are outside the browser tsconfig.
import assert from "node:assert/strict";
import test from "node:test";

import {
  dnsGuardEnableOutcome,
  dnsGuardStateEventOutcome,
  isDnsGuardSnapshotUnknown,
} from "./dnsGuardOutcome.js";

test("applied healthy snapshot with state_unknown=true is not enable success", () => {
  const snapshot = {
    applied: true,
    state_unknown: true,
    proxy_health: "healthy",
    settings_unknown: false,
    settings_diverged: false,
  };

  assert.equal(dnsGuardEnableOutcome(snapshot), "unknown");
  assert.equal(isDnsGuardSnapshotUnknown(snapshot), true);
});

test("enable success requires known applied healthy state and known settings", () => {
  const knownHealthy = {
    applied: true,
    state_unknown: false,
    proxy_health: "healthy",
    settings_unknown: false,
    settings_diverged: false,
  };

  assert.equal(dnsGuardEnableOutcome(knownHealthy), "success");
  assert.equal(
    dnsGuardEnableOutcome({ ...knownHealthy, settings_unknown: true }),
    "unknown",
  );
  assert.equal(
    dnsGuardEnableOutcome({ ...knownHealthy, settings_unknown: null }),
    "unknown",
  );
  assert.equal(
    dnsGuardEnableOutcome({ ...knownHealthy, settings_diverged: null }),
    "warning",
  );
});

test("state event after known diverged settings is not success when settings become unknown", () => {
  const previousDiverged = {
    applied: true,
    state_unknown: false,
    settings_unknown: false,
    settings_diverged: true,
    backup_unknown: false,
    proxy_health: "degraded",
  };
  const healthyButSettingsUnknown = {
    applied: true,
    state_unknown: false,
    settings_unknown: true,
    settings_diverged: true,
    backup_unknown: false,
    proxy_health: "healthy",
  };

  assert.deepEqual(
    dnsGuardStateEventOutcome(previousDiverged, healthyButSettingsUnknown),
    { kind: "warning", reason: "unknown" },
  );
  assert.deepEqual(
    dnsGuardStateEventOutcome(
      { ...previousDiverged, applied: false, proxy_health: "healthy" },
      healthyButSettingsUnknown,
    ),
    { kind: "warning", reason: "unknown" },
  );
});

test("persisting diverged settings block state-event success, known healthy state allows it", () => {
  const previousDiverged = {
    applied: true,
    state_unknown: false,
    settings_unknown: false,
    settings_diverged: true,
    backup_unknown: false,
    proxy_health: "degraded",
  };
  const healthyButDiverged = {
    applied: true,
    state_unknown: false,
    settings_unknown: false,
    settings_diverged: true,
    backup_unknown: false,
    proxy_health: "healthy",
  };

  assert.deepEqual(
    dnsGuardStateEventOutcome(previousDiverged, healthyButDiverged),
    { kind: "warning", reason: "settings_diverged" },
  );
  assert.deepEqual(
    dnsGuardStateEventOutcome(
      { ...previousDiverged, applied: false, proxy_health: "healthy" },
      healthyButDiverged,
    ),
    { kind: "warning", reason: "settings_diverged" },
  );

  const knownHealthy = { ...healthyButDiverged, settings_diverged: false };
  assert.deepEqual(
    dnsGuardStateEventOutcome(
      { ...previousDiverged, settings_diverged: false },
      knownHealthy,
    ),
    { kind: "success", reason: "proxy_recovered" },
  );
  assert.deepEqual(
    dnsGuardStateEventOutcome(
      {
        ...previousDiverged,
        applied: false,
        settings_diverged: false,
        proxy_health: "healthy",
      },
      knownHealthy,
    ),
    { kind: "success", reason: "applied" },
  );

  assert.notEqual(
    dnsGuardStateEventOutcome(previousDiverged, {
      ...knownHealthy,
      state_unknown: null,
    }).kind,
    "success",
  );
  assert.notEqual(
    dnsGuardStateEventOutcome(previousDiverged, {
      ...knownHealthy,
      settings_diverged: null,
    }).kind,
    "success",
  );
});
