import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

test('/pro_success redirects valid Stripe session to homepage pro anchor', async () => {
  const res = await handleRequest(new Request('https://x/pro_success?session_id=cs_test_abcdefghijklmnop'));
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/?pro_session=cs_test_abcdefghijklmnop#pro');
});

test('/pro_success falls back to /#pro for invalid or missing session id', async () => {
  const res = await handleRequest(new Request('https://x/pro_success?session_id=not_a_session'));
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/#pro');
});
