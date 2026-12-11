const assert = require('assert');
const sanitizeHtml = require('../index.js');
const chainModule = require('../transform-chain.js');
const {
  createTransformChain,
  Transaction,
  fingerprint
} = chainModule;

// Fixed samples for the per-document transactional transform chain.
//
// The same transform callbacks and the same tag-keyed configuration are
// shared by every document in the batch. The sequence interleaves a safe
// document, a document whose callback throws after staging writes, and the
// corrected (recovery) document, followed by another safe document.

const TAG_CONFIG = {
  span: {
    rename: 'chain-span',
    ruleAttr: 'data-rule'
  },
  mark: {
    rename: 'chain-mark',
    ruleAttr: 'data-rule'
  }
};

const CHAIN_OPTIONS = {
  allowedTags: [ 'p', 'strong', 'chain-span', 'chain-mark' ],
  allowedAttributes: {
    'chain-span': [ 'data-event', 'data-rule', 'data-chain' ],
    'chain-mark': [ 'data-event', 'data-rule' ]
  },
  transformTags: {}
};

// Build the shared callback set. `spy` records every callback invocation so
// tests can prove the full chain runs for the corrected document.
function buildFixedChain(context) {
  context = context || {};
  const spy = {
    span: [],
    wildcard: []
  };

  function sharedSpanTransform(tagName, attribs, tx) {
    spy.span.push({
      event: tx.document.event,
      tag: tagName
    });
    // Read the configuration whose name matches the current tag.
    const rule = tx.config[tagName] || {};
    // Transactional counter and rule cache writes.
    tx.counter('span-calls');
    tx.cacheSet('rule:' + tagName + ':' + tx.document.event, rule);
    // Modify temporary attributes: one on the element itself and one in the
    // transaction's document-scoped temporary store.
    attribs['data-event'] = tx.document.event;
    attribs[rule.ruleAttr || 'data-rule'] = rule.rename || tagName;
    tx.tempSet('tmp-attr:' + tagName, tx.document.event);
    if (tx.document.throwAt === 'span') {
      throw new Error('SPAN_CALLBACK_FAILURE:' + tx.document.event);
    }
    return {
      tagName: rule.rename || tagName,
      attribs: attribs
    };
  }

  function sharedMarkTransform(tagName, attribs, tx) {
    spy.span.push({
      event: tx.document.event,
      tag: tagName
    });
    const rule = tx.config[tagName] || {};
    tx.counter('mark-calls');
    tx.cacheSet('rule:' + tagName + ':' + tx.document.event, rule);
    attribs['data-event'] = tx.document.event;
    attribs[rule.ruleAttr || 'data-rule'] = rule.rename || tagName;
    if (tx.document.throwAt === 'mark') {
      throw new Error('MARK_CALLBACK_FAILURE:' + tx.document.event);
    }
    return {
      tagName: rule.rename || tagName,
      attribs: attribs
    };
  }

  // The native wildcard stage of sanitize-html's transform chain runs after
  // the tag-specific stage (and sees the rewritten tag name).
  function wildcardStage(tagName, attribs, tx) {
    spy.wildcard.push({
      event: tx.document.event,
      tag: tagName
    });
    if (tagName === 'chain-span') {
      tx.counter('wildcard-span');
      attribs['data-chain'] = 'ok';
    }
    return {
      tagName: tagName,
      attribs: attribs
    };
  }

  const options = {
    allowedTags: CHAIN_OPTIONS.allowedTags.slice(),
    allowedAttributes: JSON.parse(JSON.stringify(CHAIN_OPTIONS.allowedAttributes)),
    transformTags: {
      span: sharedSpanTransform,
      mark: sharedMarkTransform,
      '*': wildcardStage
    }
  };

  const chain = sanitizeHtml.createTransformChain(options, {
    config: context.config || TAG_CONFIG
  });
  return {
    chain: chain,
    spy: spy,
    options: options
  };
}

const SAFE_1 = {
  id: 'safe-1',
  event: 'safe-1',
  html: '<p>safe</p><span>one</span>'
};
const FAIL_1 = {
  id: 'fail-1',
  event: 'boom-1',
  throwAt: 'span',
  html: '<p>fail</p><span>bad</span>'
};
const RECOVER_1 = {
  id: 'recover-1',
  event: 'recover-1',
  html: '<p>recovered</p><span>two</span>'
};
const SAFE_2 = {
  id: 'safe-2',
  event: 'safe-2',
  html: '<span>three</span>'
};

const SAFE_1_HTML = '<p>safe</p><chain-span data-event="safe-1" data-rule="chain-span" data-chain="ok">one</chain-span>';
const RECOVER_1_HTML = '<p>recovered</p><chain-span data-event="recover-1" data-rule="chain-span" data-chain="ok">two</chain-span>';
const SAFE_2_HTML = '<chain-span data-event="safe-2" data-rule="chain-span" data-chain="ok">three</chain-span>';

describe('transform-chain per-document transactions', function () {
  it('runs the interleaved safe, failing and recovered fixed samples', function () {
    const built = buildFixedChain();
    const chain = built.chain;

    // 1. Safe document: output reflects only this document's event.
    const safe1 = chain.runDocument(SAFE_1);
    assert.strictEqual(safe1, SAFE_1_HTML);
    assert.ok(safe1.indexOf('safe-1') !== -1);
    assert.ok(safe1.indexOf('boom-1') === -1);

    // 2. Failing document: the original error reaches the caller, no HTML is
    // returned, and every staged write is cleaned before the throw surfaces.
    assert.throws(function () {
      chain.runDocument(FAIL_1);
    }, /SPAN_CALLBACK_FAILURE:boom-1/);

    assert.strictEqual(chain.stats.rejected, 1);
    assert.strictEqual(chain.stats.rolledBack, 1);
    // Counter increment from the failed callback was staged and rolled back;
    // only SAFE_1's committed increment remains.
    assert.strictEqual(chain.getCounter('span-calls'), 1);
    assert.strictEqual(chain.getCounter('wildcard-span'), 1);
    // The failed callback's rule-cache write is gone; the successful one is
    // committed.
    assert.strictEqual(chain.ruleCache.has('rule:span:boom-1'), false);
    assert.strictEqual(chain.ruleCache.has('rule:span:safe-1'), true);
    // The failed document never published a policy snapshot.
    assert.strictEqual(chain.policyCache.size, 1);

    // 3. Corrected/recovery document re-runs the complete chain from scratch.
    const recover1 = chain.runDocument(RECOVER_1);
    assert.strictEqual(recover1, RECOVER_1_HTML);
    assert.ok(recover1.indexOf('recover-1') !== -1);
    assert.ok(recover1.indexOf('boom-1') === -1);
    assert.ok(recover1.indexOf('safe-1') === -1);
    // Both the tag-specific stage and the wildcard stage ran for the
    // corrected document (the wildcard saw p then the rewritten span).
    const recoverSpanCalls = built.spy.span.filter(function (c) {
      return c.event === 'recover-1';
    });
    assert.deepStrictEqual(recoverSpanCalls, [ {
      event: 'recover-1',
      tag: 'span'
    } ]);
    const recoverWildcardTags = built.spy.wildcard
      .filter(function (c) {
        return c.event === 'recover-1';
      })
      .map(function (c) {
        return c.tag;
      });
    assert.deepStrictEqual(recoverWildcardTags, [ 'p', 'chain-span' ]);

    // The failed document's callback did run (proving the sample really
    // exercised the throw), but its effects were rolled back.
    assert.ok(built.spy.span.some(function (c) {
      return c.event === 'boom-1' && c.tag === 'span';
    }));

    // 4. A further safe document starts from the clean committed state and
    // only carries its own event.
    const safe2 = chain.runDocument(SAFE_2);
    assert.strictEqual(safe2, SAFE_2_HTML);
    assert.ok(safe2.indexOf('safe-2') !== -1);
    [ 'safe-1', 'boom-1', 'recover-1' ].forEach(function (other) {
      assert.ok(safe2.indexOf(other) === -1, 'safe-2 must not contain ' + other);
    });

    // Final committed state excludes every failed document.
    assert.strictEqual(chain.getCounter('span-calls'), 3);
    assert.strictEqual(chain.getCounter('wildcard-span'), 3);
    assert.deepStrictEqual(Array.from(chain.ruleCache.keys()), [
      'rule:span:safe-1',
      'rule:span:recover-1',
      'rule:span:safe-2'
    ]);
    assert.strictEqual(chain.policyCache.size, 1);
    assert.strictEqual(chain.stats.fulfilled, 3);
    assert.strictEqual(chain.stats.rejected, 1);
  });

  it('batch settlement keeps each document isolated and publishes no half HTML', function () {
    const built = buildFixedChain();
    const batch = built.chain.runBatch([
      SAFE_1, FAIL_1, RECOVER_1, SAFE_2,
      {
        id: 'fail-2',
        event: 'boom-2',
        throwAt: 'span',
        html: '<span>also bad</span>'
      },
      {
        id: 'recover-2',
        event: 'recover-2',
        html: '<span>final</span>'
      }
    ]);

    assert.strictEqual(batch.results.length, 6);
    assert.deepStrictEqual(batch.results.map(function (r) {
      return r.status;
    }), [
      'fulfilled', 'rejected', 'fulfilled', 'fulfilled', 'rejected', 'fulfilled'
    ]);
    assert.strictEqual(batch.fulfilled.length, 4);
    assert.strictEqual(batch.rejected.length, 2);

    // Rejected documents carry the original error and no HTML at all.
    batch.rejected.forEach(function (result) {
      assert.strictEqual(result.html, null);
      assert.ok(result.error instanceof Error);
    });
    assert.match(batch.results[1].error.message, /SPAN_CALLBACK_FAILURE:boom-1/);
    assert.match(batch.results[4].error.message, /SPAN_CALLBACK_FAILURE:boom-2/);

    // Each successful output reflects only its own document event.
    const byId = {};
    batch.fulfilled.forEach(function (r) {
      byId[r.id] = r.html;
    });
    assert.strictEqual(byId['safe-1'], SAFE_1_HTML);
    assert.strictEqual(byId['recover-1'], RECOVER_1_HTML);
    assert.strictEqual(byId['safe-2'], SAFE_2_HTML);
    assert.strictEqual(
      byId['recover-2'],
      '<chain-span data-event="recover-2" data-rule="chain-span" data-chain="ok">final</chain-span>'
    );
    Object.keys(byId).forEach(function (id) {
      const html = byId[id];
      [ 'boom-1', 'boom-2' ].forEach(function (bad) {
        assert.ok(html.indexOf(bad) === -1, id + ' must not leak ' + bad);
      });
    });

    // Both failures were rolled back; the four successes committed.
    assert.strictEqual(built.chain.getCounter('span-calls'), 4);
    assert.deepStrictEqual(Array.from(built.chain.ruleCache.keys()).sort(), [
      'rule:span:recover-1',
      'rule:span:recover-2',
      'rule:span:safe-1',
      'rule:span:safe-2'
    ].sort());
    assert.strictEqual(built.chain.policyCache.size, 1);
  });

  it('does not let a failed callback mutate subsequent rules or the frozen config', function () {
    const originalConfig = {
      span: {
        rename: 'chain-span',
        ruleAttr: 'data-rule'
      }
    };
    const chain = sanitizeHtml.createTransformChain({
      allowedTags: [ 'p', 'chain-span', 'HACKED-boom' ],
      allowedAttributes: {
        'chain-span': [ 'data-event', 'data-rule' ],
        'HACKED-boom': [ 'data-event', 'data-rule' ]
      },
      transformTags: {
        span: function (tagName, attribs, tx) {
          attribs['data-event'] = tx.document.event;
          if (tx.document.fail) {
            // The failed document rewrites its per-document config copy and
            // stages a new rule/counter before throwing.
            tx.config.span.rename = 'HACKED-' + tx.document.event;
            tx.cacheSet('mutated-rule', tx.config.span);
            tx.counter('rule-mutations');
            throw new Error('config-mutation-failure');
          }
          return {
            tagName: tx.config.span.rename,
            attribs: attribs
          };
        }
      }
    }, { config: originalConfig });

    // The chain snapshots and freezes the baseline configuration.
    assert.ok(Object.isFrozen(chain.config));
    assert.strictEqual(chain.config.span.rename, 'chain-span');
    // The caller mutating its own object after construction cannot reach it.
    originalConfig.span.rename = 'caller-mutated';
    assert.strictEqual(chain.config.span.rename, 'chain-span');

    assert.throws(function () {
      chain.runDocument({
        id: 'bad',
        event: 'boom',
        fail: true,
        html: '<span>x</span>'
      });
    }, /config-mutation-failure/);

    // Rollback removed the staged mutation and counter.
    assert.strictEqual(chain.ruleCache.has('mutated-rule'), false);
    assert.strictEqual(chain.getCounter('rule-mutations'), 0);

    // The corrected document reads the pristine baseline rule and renames
    // back to chain-span; the failed config rewrite never leaked.
    const recovered = chain.runDocument({
      id: 'ok',
      event: 'recovered',
      html: '<span>y</span>'
    });
    assert.strictEqual(
      recovered,
      '<chain-span data-event="recovered">y</chain-span>'
    );
    assert.strictEqual(chain.config.span.rename, 'chain-span');
  });

  it('keeps per-document temporary state invisible to later documents', function () {
    const seenBeforeWrite = [];
    const chain = createTransformChain({
      allowedTags: [ 'span-x' ],
      allowedAttributes: { 'span-x': [ 'data-event' ] },
      transformTags: {
        span: function (tagName, attribs, tx) {
          // A fresh transaction must never observe a previous document's
          // temporary key.
          seenBeforeWrite.push(tx.tempGet('secret-temp'));
          tx.tempSet('secret-temp', tx.document.event);
          attribs['data-event'] = tx.document.event;
          if (tx.document.fail) {
            throw new Error('temp-failure');
          }
          return {
            tagName: 'span-x',
            attribs: attribs
          };
        }
      }
    });

    assert.throws(function () {
      chain.runDocument({
        event: 'first-bad',
        fail: true,
        html: '<span>a</span>'
      });
    }, /temp-failure/);
    const after = chain.runDocument({
      event: 'after',
      html: '<span>b</span>'
    });
    assert.strictEqual(after, '<span-x data-event="after">b</span-x>');
    // Every transaction saw the temporary key as absent before writing.
    assert.deepStrictEqual(seenBeforeWrite, [ undefined, undefined ]);
  });

  it('isolates chain stores between instances and resets with clear()', function () {
    const make = function () {
      return createTransformChain({
        allowedTags: [ 'span-x' ],
        allowedAttributes: { 'span-x': [ 'data-event' ] },
        transformTags: {
          span: function (tagName, attribs, tx) {
            tx.counter('uses');
            tx.cacheSet('k', 'v');
            attribs['data-event'] = tx.document.event;
            return {
              tagName: 'span-x',
              attribs: attribs
            };
          }
        }
      });
    };
    const chainA = make();
    const chainB = make();
    chainA.runDocument({
      event: 'a',
      html: '<span>1</span>'
    });
    assert.strictEqual(chainA.getCounter('uses'), 1);
    assert.strictEqual(chainB.getCounter('uses'), 0);
    assert.strictEqual(chainB.ruleCache.has('k'), false);
    assert.strictEqual(chainA.policyCache.size, 1);
    assert.strictEqual(chainB.policyCache.size, 0);

    chainA.clear();
    assert.deepStrictEqual(chainA.size(), {
      policies: 0,
      rules: 0,
      counters: 0
    });
    assert.strictEqual(chainA.stats.fulfilled, 0);
    // B is untouched by A's reset.
    assert.strictEqual(chainB.getCounter('uses'), 0);
  });

  it('snapshots options at construction so later caller mutations cannot reach the chain', function () {
    const options = {
      allowedTags: [ 'p', 'span-x' ],
      allowedAttributes: { 'span-x': [ 'data-e' ] },
      transformTags: {
        span: function (tagName, attribs) {
          return {
            tagName: 'span-x',
            attribs: attribs
          };
        }
      }
    };
    const chain = createTransformChain(options);
    // The caller mutates the nested rule collections after handing the
    // configuration to the chain.
    options.allowedTags.push('script');
    options.allowedAttributes['span-x'].push('data-evil');
    options.transformTags = {};

    const out = chain.runDocument(
      '<span data-e="1" data-evil="2" onclick="x">y</span>'
    );
    assert.strictEqual(out, '<span-x data-e="1">y</span-x>');
    assert.deepStrictEqual(chain.baseOptions.allowedTags, [ 'p', 'span-x' ]);
    assert.deepStrictEqual(chain.baseOptions.allowedAttributes['span-x'], [ 'data-e' ]);
    assert.strictEqual(typeof chain.baseOptions.transformTags.span, 'function');
  });
});

describe('Transaction commit and rollback primitives', function () {
  it('stages writes and publishes them only on commit', function () {
    const chain = createTransformChain({});
    const tx = new Transaction(chain, {
      id: 't1',
      event: 't1',
      html: ''
    });
    tx.counter('c', 2);
    tx.cacheSet('rule-key', { ok: true });
    tx.tempSet('tmp', 'value');
    tx.config.span = { rename: 'x' };

    // Inside the transaction the staged values are visible...
    assert.strictEqual(tx.getCounter('c'), 2);
    assert.deepStrictEqual(tx.cacheGet('rule-key'), { ok: true });
    // ...but the committed chain stores are untouched.
    assert.strictEqual(chain.getCounter('c'), 0);
    assert.strictEqual(chain.ruleCache.has('rule-key'), false);

    tx.commit();
    assert.strictEqual(tx.committed, true);
    assert.strictEqual(chain.getCounter('c'), 2);
    assert.deepStrictEqual(chain.ruleCache.get('rule-key'), { ok: true });
    // Temporary scratch and the per-document config copy are released.
    assert.strictEqual(tx.temp.size, 0);
    assert.strictEqual(tx.config, null);
    // Commit is idempotent.
    tx.commit();
    assert.strictEqual(chain.getCounter('c'), 2);
  });

  it('rollback discards staged counters, cache writes and temp state', function () {
    const chain = createTransformChain({});
    const tx = new Transaction(chain, {
      id: 't2',
      event: 't2',
      html: ''
    });
    tx.counter('c', 5);
    tx.cacheSet('doomed', 'value');
    tx.tempSet('doomed-tmp', 'value');
    const error = new Error('boom');
    tx.rollback(error);

    assert.strictEqual(tx.rolledBack, true);
    assert.strictEqual(tx.error, error);
    assert.strictEqual(chain.getCounter('c'), 0);
    assert.strictEqual(chain.ruleCache.has('doomed'), false);
    assert.strictEqual(tx.temp.size, 0);
    assert.strictEqual(tx.config, null);
    // Rollback is idempotent and a later transaction starts clean.
    tx.rollback(new Error('again'));
    const next = new Transaction(chain, {
      id: 't3',
      event: 't3',
      html: ''
    });
    assert.strictEqual(next.cacheGet('doomed'), undefined);
    assert.strictEqual(next.getCounter('c'), 0);
  });
});

describe('policy cache snapshots and fingerprints', function () {
  it('registers deep-frozen committed snapshots isolated from the caller object', function () {
    const chain = createTransformChain({});
    const policy = {
      allowedTags: [ 'p', 'span' ],
      allowedAttributes: { span: [ 'data-x' ] }
    };
    const entry = chain.registerPolicy(policy);
    assert.ok(Object.isFrozen(entry.policy));
    assert.ok(Object.isFrozen(entry.policy.allowedTags));
    assert.ok(Object.isFrozen(entry.policy.allowedAttributes.span));

    policy.allowedTags.push('script');
    policy.allowedAttributes.span.push('onclick');
    assert.deepStrictEqual(entry.policy.allowedTags, [ 'p', 'span' ]);
    assert.deepStrictEqual(entry.policy.allowedAttributes.span, [ 'data-x' ]);

    // The same structural policy resolves to the same cache entry.
    const again = chain.registerPolicy({
      allowedTags: [ 'p', 'span' ],
      allowedAttributes: { span: [ 'data-x' ] }
    });
    assert.strictEqual(again.key, entry.key);
    assert.strictEqual(chain.policyCache.size, 1);
  });

  it('fingerprints distinguish configurations that differ only by callback identity', function () {
    const fnA = function transformA() {};
    const fnB = function transformB() {};
    const fpA1 = fingerprint({ transformTags: { span: fnA } });
    const fpA2 = fingerprint({ transformTags: { span: fnA } });
    const fpB = fingerprint({ transformTags: { span: fnB } });
    assert.strictEqual(fpA1, fpA2);
    assert.notStrictEqual(fpA1, fpB);
    // RegExps are fingerprinted by source and flags.
    assert.strictEqual(
      fingerprint({ pattern: /foo/gi }),
      fingerprint({ pattern: /foo/gi })
    );
    assert.notStrictEqual(
      fingerprint({ pattern: /foo/g }),
      fingerprint({ pattern: /foo/i })
    );
  });

  it('does not cache a failed document policy and keeps a later good policy', function () {
    const chain = sanitizeHtml.createTransformChain({
      allowedTags: [ 'p', 'chain-span' ],
      allowedAttributes: { 'chain-span': [ 'data-event' ] },
      transformTags: {
        span: function (tagName, attribs, tx) {
          attribs['data-event'] = tx.document.event;
          if (tx.document.fail) {
            throw new Error('policy-failure');
          }
          return {
            tagName: 'chain-span',
            attribs: attribs
          };
        }
      }
    });

    assert.throws(function () {
      // This document tightens allowedTags to just p via a per-document
      // options override and then fails inside the shared callback.
      chain.runDocument({
        event: 'bad',
        fail: true,
        html: '<span>x</span>',
        options: { allowedTags: [ 'p' ] }
      });
    }, /policy-failure/);
    assert.strictEqual(chain.policyCache.size, 0);

    const good = chain.runDocument({
      event: 'good',
      html: '<span>y</span>'
    });
    assert.strictEqual(good, '<chain-span data-event="good">y</chain-span>');
    assert.strictEqual(chain.policyCache.size, 1);
    const snapshot = Array.from(chain.policyCache.values())[0];
    assert.deepStrictEqual(snapshot.allowedTags, [ 'p', 'chain-span' ]);
  });
});

describe('compatibility with ordinary sanitize-html behavior', function () {
  it('keeps the ordinary default cleaning output unchanged', function () {
    assert.strictEqual(
      sanitizeHtml('<p>ok</p><script>alert(1)</script><b>bold</b>'),
      '<p>ok</p><b>bold</b>'
    );
    assert.strictEqual(sanitizeHtml(null), '');
    assert.strictEqual(sanitizeHtml(5), '5');
  });

  it('produces identical output through a callback-free chain and direct sanitizeHtml', function () {
    const profiles = [
      {},
      {
        allowedTags: [ 'p', 'b', 'i' ],
        allowedAttributes: { p: [ 'class' ] }
      },
      {
        allowedTags: false,
        allowedAttributes: false
      },
      {
        allowedTags: [],
        allowedAttributes: false,
        disallowedTagsMode: 'escape'
      },
      { disallowedTagsMode: 'recursiveEscape' },
      {
        allowedTags: [ 'p', 'div' ],
        allowedAttributes: { p: [ 'class' ] },
        allowedClasses: { p: [ 'foo', /bar/ ] }
      }
    ];
    const samples = [
      '<p class="foo bar" id="x">Hi <b>bold</b><script>s</script></p>',
      '<div><img src="x.png" alt="y"></div>',
      '<a href="javascript:alert(1)">x</a>',
      'Text <span>unexpected</span> tail'
    ];
    profiles.forEach(function (profile) {
      const chain = createTransformChain(profile);
      samples.forEach(function (sample) {
        assert.strictEqual(
          chain.runDocument(sample),
          sanitizeHtml(sample, profile),
          'parity mismatch for profile ' + JSON.stringify(profile).slice(0, 80)
        );
      });
    });
  });

  it('preserves the direct callback-throw contract without a chain', function () {
    assert.throws(function () {
      sanitizeHtml('<span>x</span>', {
        transformTags: {
          span: function () {
            throw new Error('direct-callback-boom');
          }
        }
      });
    }, /direct-callback-boom/);
  });

  it('exposes the chain API on the sanitizeHtml export and via transformBatch', function () {
    assert.strictEqual(typeof sanitizeHtml.createTransformChain, 'function');
    assert.strictEqual(sanitizeHtml.TransformChain, chainModule.TransformChain);
    assert.strictEqual(typeof sanitizeHtml.transformBatch, 'function');

    const batch = sanitizeHtml.transformBatch([
      '<p>plain</p>',
      {
        event: 'with-callback',
        html: '<span>x</span>'
      },
      {
        event: 'bad',
        fail: true,
        html: '<span>y</span>'
      }
    ], {
      allowedTags: [ 'p', 'span' ],
      allowedAttributes: { span: [ 'data-event' ] },
      transformTags: {
        span: function (tagName, attribs, tx) {
          if (tx.document.fail) {
            throw new Error('batch-convenience-boom');
          }
          attribs['data-event'] = tx.document.event;
          return {
            tagName: 'span',
            attribs: attribs
          };
        }
      }
    });

    assert.strictEqual(batch.results.length, 3);
    assert.strictEqual(batch.results[0].html, '<p>plain</p>');
    assert.strictEqual(batch.results[1].html, '<span data-event="with-callback">x</span>');
    assert.strictEqual(batch.results[2].status, 'rejected');
    assert.match(batch.results[2].error.message, /batch-convenience-boom/);
  });

  it('does not mutate sanitizeHtml.defaults for calls with nested options', function () {
    const defaultTags = sanitizeHtml.defaults.allowedTags.slice();
    const defaultAttributes = JSON.stringify(sanitizeHtml.defaults.allowedAttributes);
    sanitizeHtml('<p>x</p>', {
      allowedAttributes: { p: [ 'class' ] },
      transformTags: {
        p: function (tagName, attribs) {
          return {
            tagName: tagName,
            attribs: attribs
          };
        }
      }
    });
    assert.deepStrictEqual(sanitizeHtml.defaults.allowedTags, defaultTags);
    assert.strictEqual(
      JSON.stringify(sanitizeHtml.defaults.allowedAttributes),
      defaultAttributes
    );
  });

  it('keeps string transform rules and simpleTransform working inside a chain', function () {
    const chain = createTransformChain({
      allowedTags: [ 'ul', 'li' ],
      allowedAttributes: { ul: [ 'class' ] },
      transformTags: { ol: 'ul' }
    });
    assert.strictEqual(
      chain.runDocument('<ol><li>Hello</li></ol>'),
      '<ul><li>Hello</li></ul>'
    );

    const chain2 = sanitizeHtml.createTransformChain({
      allowedTags: [ 'ul' ],
      allowedAttributes: { ul: [ 'class' ] },
      transformTags: { ol: sanitizeHtml.simpleTransform('ul', { class: 'foo' }) }
    });
    assert.strictEqual(
      chain2.runDocument('<ol>x</ol>'),
      '<ul class="foo">x</ul>'
    );
  });
});
