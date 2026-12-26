import assert from "node:assert/strict";
import test from "node:test";
import { logoutLocally } from "../src/logout.ts";

test("local logout finishes when remote revocation hangs and cannot change a later session", async () => {
  let finishRevocation;
  let session = "old";
  let message;
  const revoked = new Promise((resolve) => { finishRevocation = resolve; });
  let remoteToken;

  await Promise.race([
    logoutLocally("old", async (notice) => { session = null; message = notice; }, (token) => {
      remoteToken = token;
      return revoked;
    }),
    new Promise((_, reject) => setTimeout(() => reject(new Error("local logout stalled")), 1000)),
  ]);

  assert.equal(session, null);
  assert.match(message, /未确认/);
  assert.equal(remoteToken, "old");
  session = "new";
  finishRevocation({ revoked: true });
  await Promise.resolve();
  assert.equal(session, "new");
});

test("local logout survives an offline revocation and reports unconfirmed status", async () => {
  let cleared = false;
  let message;
  await logoutLocally("old", async (notice) => { cleared = true; message = notice; }, async () => {
    throw new Error("offline");
  });
  await Promise.resolve();
  assert.equal(cleared, true);
  assert.match(message, /未确认/);
});

test("a failed local delete still attempts remote revocation and reports the error", async () => {
  let called = false;
  await assert.rejects(logoutLocally("old", async () => { throw new Error("storage"); }, async () => {
    called = true;
  }), /storage/);
  assert.equal(called, true);
});

test("logout without a stored token clears local state without revocation", async () => {
  let cleared = false;
  let called = false;
  await logoutLocally(null, async (notice) => { cleared = true; assert.equal(notice, undefined); }, async () => {
    called = true;
  });
  assert.equal(cleared, true);
  assert.equal(called, false);
});
