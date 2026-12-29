import test from 'node:test';
import assert from 'node:assert/strict';
import { createContext, Script } from 'node:vm';
import { handleRequest } from '../src/worker.js';
import { renderHomePage, renderActionsPage, renderDockerPage } from '../src/ui.js';

const PAID_OFFERS = [
  { label: 'Entry Deep Audit \u2014 $2 for 1 Pro audit', price: '2', priceCurrency: 'USD', name: '1 Pro audit' },
  {
    label: 'Instant Deep Audit + Fix Patch — $9 for 5 Pro audits',
    price: '9',
    priceCurrency: 'USD',
    name: '5 Pro audits'
  },
  {
    label: 'Deep Audit — $19 for 25 Pro audits',
    price: '19',
    priceCurrency: 'USD',
    name: '25 Pro audits'
  },
  {
    label: 'Bundle Pack — $49 for 100 Pro audits',
    price: '49',
    priceCurrency: 'USD',
    name: '100 Pro audits'
  }
];

function getJsonLd(html) {
  const match = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
  assert.ok(match, 'expected JSON-LD script');
  return JSON.parse(match[1]);
}

function getCheckoutButtons(html) {
  return [...html.matchAll(/<button\b[^>]*class="[^"]*\bcheckout-btn\b[^"]*"[^>]*>([\s\S]*?)<\/button>/g)].map((match) => ({
    tag: match[0].replace(/\s+/g, ' ').trim(),
    label: match[1].replace(/\s+/g, ' ').trim()
  }));
}

function assertPricingSection(html, sectionLabel) {
  const freeLabelMatches = html.match(/>\s*Free Live Scanner — \$0\s*</g) || [];
  assert.equal(freeLabelMatches.length, 1, `${sectionLabel}: should render the visible free scanner label exactly once`);
  const buttons = getCheckoutButtons(html);
  assert.equal(buttons.length, PAID_OFFERS.length, `${sectionLabel}: should render exactly three pricing buttons`);
  assert.deepEqual(buttons.map((button) => button.label), PAID_OFFERS.map((offer) => offer.label), `${sectionLabel}: checkout button labels should match expected paid offers once each`);
  if (sectionLabel === 'home') {
    const explanations = [...html.matchAll(/<div id="proActivation">([^<]*)<\/div>/g)];
    assert.equal(explanations.length, 1, 'home: should render one Pro activation panel');
    const [explanation] = explanations;
    assert.match(explanation[1], /After payment, ToolShield displays your Pro API key/);
    assert.match(explanation[1], /The Deep Audit Runner uses it automatically in this browser/);
    assert.match(explanation[1], /Bearer in the Authorization header/);
    assert.match(explanation[1], /Your free report is not imported into Pro/);
    const firstButtonIndex = html.indexOf('Instant Deep Audit + Fix Patch — $9 for 5 Pro audits');
    assert.ok(explanation.index < firstButtonIndex, 'home: should place activation instructions before the pricing buttons');
  }

  const jsonLd = getJsonLd(html);
  assert.equal(jsonLd['@type'], 'SoftwareApplication');
  assert.ok(Array.isArray(jsonLd.offers), `${sectionLabel}: expected JSON-LD offers array`);

  const freeOffer = jsonLd.offers.find((offer) => offer?.price === '0');
  assert.deepEqual(freeOffer, {
    '@type': 'Offer',
    price: '0',
    priceCurrency: 'USD',
    name: 'Free Live Scanner'
  }, `${sectionLabel}: free offer should be present in JSON-LD`);

  const paidOffers = jsonLd.offers.filter((offer) => offer?.price !== '0');
  assert.deepEqual(
    paidOffers.map(({ '@type': type, price, priceCurrency, name }) => ({ '@type': type, price, priceCurrency, name })),
    PAID_OFFERS.map(({ price, priceCurrency, name }) => ({ '@type': 'Offer', price, priceCurrency, name })),
    `${sectionLabel}: JSON-LD paid offers should match rendered pricing buttons`
  );
}

test('renderHomePage presents visible free scanner label once, exactly three paid offer buttons, and free structured data', () => {
  assertPricingSection(renderHomePage('https://example.com'), 'home');
});

test('renderActionsPage presents visible free scanner label once, pricing buttons once in its paid offers section, and free structured data', () => {
  assertPricingSection(renderActionsPage('https://example.com'), 'actions');
});

test('renderDockerPage presents visible free scanner label once, pricing buttons once in its paid offers section, and free structured data', () => {
  assertPricingSection(renderDockerPage('https://example.com'), 'docker');
});




test('pricing buttons expose descriptive accessible names with buy, plan, price, and quantity context', () => {
  for (const [sectionLabel, html] of [
    ['home', renderHomePage('https://example.com')],
    ['actions', renderActionsPage('https://example.com')],
    ['docker', renderDockerPage('https://example.com')]
  ]) {
    const ariaLabels = [...html.matchAll(/<button\b[^>]*class="[^"]*\bcheckout-btn\b[^"]*"[^>]*aria-label="([^"]+)"[^>]*>/g)].map((match) => match[1]);
    assert.deepEqual(
      ariaLabels,
      PAID_OFFERS.map((offer) => `Buy ${offer.label}`),
      `${sectionLabel}: checkout buttons should expose contextual accessible names`
    );
  }
});
test('renderHomePage hero pro link targets matching #pro section and references the $9 tier', () => {
  const html = renderHomePage('https://example.com');
  const hero = html.match(/<section class="panel hero">([\s\S]*?)<\/section>/);
  assert.ok(hero);
  const link = hero[1].match(/<a class="secondary" href="#([^"]+)">See the \$9 pack — 5 Pro audits<\/a>/);
  assert.ok(link);
  assert.equal(link[1], 'pro');
  const pro = html.match(/<section id="pro"[^>]*>([\s\S]*?)<\/section>/);
  assert.ok(pro);
  assert.match(pro[1], /Instant Deep Audit \+ Fix Patch — \$9 for 5 Pro audits/);
});


test('renderHomePage explains the $9 pack with supported download copy', () => {
  const html = renderHomePage('https://example.com');
  assert.match(html, /<h3>What does the \$9 pack include\?<\/h3>/);
  assert.match(html, /You can run five Pro audits\. Each includes an executive report, SARIF 2\.1\.0, and Fix Patch &amp; CI Gate downloads\./);
});

test('pricing page links to the actual homepage Pro section, not /#pricing', async () => {
  const html = await (await handleRequest(new Request('https://x/pricing'))).text();
  assert.doesNotMatch(html, /href=["'][^"']*\/#pricing["']/i);
  assert.match(html, /href="\/#pro">Homepage pricing section/);
});


test('pricing scripts initialize the resume banner and bind every checkout tier', async () => {
  const response = await handleRequest(new Request('https://x/pricing'));
  assert.equal(response.status, 200);
  const html = await response.text();
  const clicks = new Map();
  const buttons = getCheckoutButtons(html).map(({ tag }) => ({
    dataset: { tier: tag.match(/data-tier="([^"]+)"/)[1] },
    addEventListener(event, listener) {
      assert.equal(event, 'click');
      assert.ok(!clicks.has(this), 'checkout should bind exactly once');
      clicks.set(this, listener);
    }
  }));
  const tiers = ['entry_2', 'single_9', 'deep_19', 'bundle_49'];
  assert.deepEqual(buttons.map((button) => button.dataset.tier), tiers);

  const requests = [];
  const location = { search: '', href: 'https://x/pricing' };
  const checkoutUrl = 'https://stripe.test/new-checkout';
  const pendingUrl = 'https://stripe.test/pending-checkout?session=abc&locale=en';
  const storage = new Map([['ts_pending_checkout', JSON.stringify({ url: pendingUrl, createdAt: Date.now() })]]);
  const banners = [];
  const context = createContext({
    location,
    localStorage: { getItem: (key) => storage.get(key), setItem: (key, value) => storage.set(key, value) },
    document: {
      getElementById: () => null,
      querySelector: (selector) => selector.includes('.price-section') && html.includes('class="panel price-section"')
        ? { insertBefore: (banner) => banners.push(banner) }
        : null,
      querySelectorAll: (selector) => selector === '.checkout-btn' ? buttons : [],
      createElement: () => ({
        children: [],
        appendChild(child) { this.children.push(child); },
        append() {},
        attributes: new Map(),
        setAttribute(key, value) { this.attributes.set(key, String(value)); },
        getAttribute(key) { return this.attributes.get(key) ?? null; },
        addEventListener() {}
      })
    },
    fetch: async (url, { method, body }) => {
      requests.push({ url, method, ...JSON.parse(body) });
      return { ok: true, json: async () => ({ checkoutUrl }) };
    },
    alert: (message) => assert.fail(message)
  });

  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.ok(scripts.length, 'expected inline pricing JavaScript');
  for (const [, source] of scripts) new Script(source, { filename: '/pricing inline script' }).runInContext(context);
  assert.equal(banners.length, 1);
  assert.equal(banners[0].id, 'ts-resume-banner');
  const resumeLink = banners[0].children.find((child) => child.className === 'cta');
  assert.equal(resumeLink?.getAttribute('href'), pendingUrl);
  assert.equal(clicks.size, tiers.length);

  for (const button of buttons) await clicks.get(button)({ currentTarget: button });
  assert.deepEqual(requests, tiers.map((tier) => ({
    url: '/api/checkout', method: 'POST', tier, scan_type: 'mcp', target: '', payload: '', projectName: 'ToolShield Audit'
  })));
  assert.equal(location.href, checkoutUrl);
});
