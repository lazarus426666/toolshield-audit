import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/worker.js';

class CountingKV {
  constructor() {
    this.m = new Map();
  }
  async get(k) {
    return this.m.get(k) ?? null;
  }
  async put(k, v) {
    this.m.set(k, v);
  }
}

function makeEnv() {
  return {
    AUDIT_KV: new CountingKV(),
    STRIPE_RESTRICTED_KEY: 'rk_test',
    STRIPE_PRICE_SINGLE_9: 'price_single_9_fake',
    STRIPE_PRICE_DEEP_19: 'price_deep_19_fake',
    STRIPE_PRICE_BUNDLE_49: 'price_bundle_49_fake',
    TOOLSHIELD_STATELESS_KEY_SECRET: 'secret_stateful',
  };
}

function mockFetchForCheckoutAndActivation(expected) {
  globalThis.fetch = async (url, init = {}) => {
    const s = String(url);
    if (s === 'https://api.stripe.com/v1/checkout/sessions') {
      const body = new URLSearchParams(init.body);
      assert.equal(body.get('mode'), 'payment');
      assert.equal(body.get('line_items[0][price]'), expected.priceId);
      assert.equal(body.get('metadata[audit_id]'), expected.auditId);
      assert.equal(body.get('metadata[tier]'), expected.tier);
      assert.equal(body.get('metadata[project_name]'), expected.projectName);
      assert.equal(body.get('metadata[scan_type]'), expected.scanType);
      assert.equal(body.get('metadata[target]'), expected.target);
      assert.equal(body.get('metadata[credits]'), String(expected.credits));
      assert.equal(body.get('metadata[mode]'), 'deep_report');
      return new Response(
        JSON.stringify({ id: expected.sessionId, url: `https://stripe.test/checkout/${expected.tier}` }),
        { headers: { 'content-type': 'application/json' } },
      );
    }
    if (s === `https://api.stripe.com/v1/checkout/sessions/${expected.sessionId}`) {
      return new Response(
        JSON.stringify({
          id: expected.sessionId,
          status: 'complete',
          payment_status: 'paid',
          amount_total: expected.tier === 'deep_19' ? 1900 : expected.tier === 'bundle_49' ? 4900 : 900,
          currency: 'usd',
          metadata: {
            audit_id: expected.auditId,
            tier: expected.tier,
            project_name: expected.projectName,
            scan_type: expected.scanType,
            target: expected.target,
            credits: String(expected.credits),
          },
        }),
        { headers: { 'content-type': 'application/json' } },
      );
    }
    throw new Error(`unexpected fetch ${s}`);
  };
}

const cases = [
  ['single_9', 5, 'price_single_9_fake', 'cs_test_single9abcdefghijklmnop'],
  ['deep_19', 25, 'price_deep_19_fake', 'cs_test_deep19abcdefghijklmnop'],
  ['bundle_49', 100, 'price_bundle_49_fake', 'cs_test_bundle49abcdefghijklmnop'],
];

for (const [tier, credits, priceId, sessionId] of cases) {
  test(`checkout then activation preserves paid billing contract for ${tier}/${credits}`, async () => {
    const env = makeEnv();
    const projectName = `Project ${tier}`;
    const target = `https://example.test/${tier}`;
    const scanType = 'mcp';

    let expectedAuditId = '';
    globalThis.fetch = async (url, init = {}) => {
      const s = String(url);
      if (s === 'https://api.stripe.com/v1/checkout/sessions') {
        const body = new URLSearchParams(init.body);
        expectedAuditId = body.get('metadata[audit_id]') || '';
        assert.match(expectedAuditId, /^audit_[a-f0-9]{32}$/);
        mockFetchForCheckoutAndActivation({
          tier,
          credits,
          priceId,
          sessionId,
          auditId: expectedAuditId,
          projectName,
          scanType,
          target,
        });
        return globalThis.fetch(url, init);
      }
      throw new Error(`unexpected fetch ${s}`);
    };

    const checkoutRes = await handleRequest(
      new Request('https://x/api/checkout', {
        method: 'POST',
        body: JSON.stringify({ tier, payload: '{"tools":[]}', projectName, target }),
      }),
      env,
    );
    assert.equal(checkoutRes.status, 200);
    const checkout = await checkoutRes.json();
    assert.equal(checkout.sessionId, sessionId);
    assert.equal(checkout.audits_included, credits);
    assert.equal(checkout.price_usd, { single_9: 9, deep_19: 19, bundle_49: 49 }[tier]);
    assert.equal(checkout.tier, tier);
    assert.equal(checkout.request.tier, tier);
    assert.equal(checkout.request.projectName, projectName);
    assert.equal(checkout.request.scanType, scanType);
    assert.equal(checkout.request.target, target);

    const activateRes = await handleRequest(new Request(`https://x/api/pro/activate?session_id=${sessionId}`), env);
    assert.equal(activateRes.status, 200);
    const activate = await activateRes.json();
    assert.equal(activate.tier, tier);
    assert.equal(activate.credits, credits);
    assert.equal(activate.credits_total, credits);
    assert.equal(activate.credits_remaining, credits);
    assert.equal(activate.target, target);
    assert.equal(activate.scan_type, scanType);
    assert.equal(activate.project_name, projectName);
    assert.equal(activate.audit_id, expectedAuditId);
  });
}
