const assert = require('assert');
const sanitizeHtml = require('../index.js');
const policy = require('../policy.js');

describe('sanitizeHtml.policy per-request snapshots', function() {
  // A fixed sample document containing tags/attributes that different
  // request-specific policies will disagree about.
  const sample = '<p>hi</p><marquee>slide</marquee><img src="x.gif" data-x="1" />';

  function baseConfig() {
    return {
      allowedTags: [ 'p', 'img' ],
      allowedAttributes: {
        img: [ 'src' ]
      },
      disallowedTagsMode: 'discard'
    };
  }

  describe('cache identity and isolation', function() {
    it('reuses one cache entry for the same initial configuration', function() {
      policy.clear();
      const entryA = policy.register(baseConfig());
      const entryB = policy.register(baseConfig());
      assert.strictEqual(entryA, entryB);
      assert.equal(policy.size(), 1);
    });

    it('hands out distinct snapshot objects per release', function() {
      const entry = policy.register(baseConfig());
      const snapA = policy.release(entry);
      const snapB = policy.release(entry);
      assert.notStrictEqual(snapA, snapB);
      assert.deepStrictEqual(snapA, snapB);
    });

    it('keeps nested arrays isolated between snapshots', function() {
      const entry = policy.register(baseConfig());
      const snapA = policy.release(entry);
      const snapB = policy.release(entry);
      assert.notStrictEqual(snapA.allowedTags, snapB.allowedTags);
      assert.notStrictEqual(snapA.allowedAttributes, snapB.allowedAttributes);
      assert.notStrictEqual(snapA.allowedAttributes.img, snapB.allowedAttributes.img);
    });
  });

  describe('interleaved requests with the same initial configuration', function() {
    it('only lets a successful document see its own request policy', function() {
      const entry = policy.register(baseConfig());

      // Tenant 1: marquee not allowed, data-x not allowed.
      const tenant1 = policy.release(entry);
      // Tenant 2 extends its own snapshot with marquee and data-x.
      const tenant2 = sanitizeHtml.policy.allowTags(
        sanitizeHtml.policy.allowAttributes(
          policy.release(entry), 'img', [ 'data-x' ]
        ),
        [ 'marquee' ]
      );
      // Tenant 3 reuses the same initial config again.
      const tenant3 = policy.release(entry);

      const output1 = sanitizeHtml(sample, tenant1);
      const output2 = sanitizeHtml(sample, tenant2);
      const output3 = sanitizeHtml(sample, tenant3);

      // Tenant 1 and 3: marquee discarded, data-x stripped.
      assert.equal(output1, '<p>hi</p>slide<img src="x.gif" />');
      assert.equal(output3, output1);
      // Tenant 2: marquee retained and data-x present.
      assert.equal(output2, '<p>hi</p><marquee>slide</marquee><img src="x.gif" data-x="1" />');
    });

    it('stays isolated when requests are interleaved tag-by-tag', function() {
      const entry = policy.register(baseConfig());
      const strict = policy.release(entry);
      const relaxed = sanitizeHtml.policy.allowTags(policy.release(entry), [ 'marquee' ]);

      // Interleave: begin strict, then relaxed, then strict again.
      const strictFirst = sanitizeHtml('<marquee>a</marquee>', strict);
      const relaxedOut = sanitizeHtml('<marquee>b</marquee>', relaxed);
      const strictAgain = sanitizeHtml('<marquee>c</marquee>', strict);

      assert.equal(strictFirst, 'a');
      assert.equal(relaxedOut, '<marquee>b</marquee>');
      assert.equal(strictAgain, 'c');
    });
  });

  describe('failed configurations and retries', function() {
    it('a failed call cannot modify the cached snapshot for later requests', function() {
      const entry = policy.register(baseConfig());
      const snapshot = policy.release(entry);

      assert.throws(function() {
        // allowedStyles together with parseStyleAttributes:false throws once
        // a style attribute is encountered; the failure must not leave any
        // residue behind in the cache.
        sanitizeHtml('<p style="color:red">x</p>', {
          ...snapshot,
          allowedTags: [ 'p' ],
          allowedAttributes: { p: [ 'style' ] },
          parseStyleAttributes: false,
          allowedStyles: { p: [ /color/ ] }
        });
      }, /allowedStyles option cannot be used/);

      const afterFailure = policy.release(entry);
      assert.deepStrictEqual(afterFailure, entry.policy);
      assert.equal(
        sanitizeHtml('<marquee>z</marquee>', afterFailure),
        'z'
      );
    });

    it('retry starts from the original configuration, not a mutated attempt', function() {
      const entry = policy.register(baseConfig());
      const first = sanitizeHtml.policy.allowTags(policy.release(entry), [ 'marquee' ]);
      assert.ok(first.allowedTags.includes('marquee'));

      // Retry from the cache entry: original tag set, no leakage.
      const retried = policy.retry(entry);
      assert.ok(!retried.allowedTags.includes('marquee'));
      assert.deepStrictEqual(retried, entry.policy);

      // Retry also accepts a (possibly modified) snapshot directly.
      const retriedFromSnapshot = policy.retry(first);
      assert.ok(!retriedFromSnapshot.allowedTags.includes('marquee'));
    });

    it('does not leak a failing tenant policy into a parallel tenant', function() {
      const entry = policy.register(baseConfig());
      const good = policy.release(entry);
      const bad = sanitizeHtml.policy.allowTags(policy.release(entry), [ 'marquee' ]);

      assert.throws(function() {
        sanitizeHtml('<p style="color:red">x</p>', {
          ...bad,
          allowedTags: [ 'p', 'marquee' ],
          allowedAttributes: { p: [ 'style' ] },
          parseStyleAttributes: false,
          allowedStyles: { p: [ /color/ ] }
        });
      }, /allowedStyles option cannot be used/);

      // The good tenant must not have inherited marquee.
      assert.ok(!good.allowedTags.includes('marquee'));
      assert.equal(sanitizeHtml('<marquee>q</marquee>', good), 'q');
      // The cache itself is unchanged too.
      assert.ok(!entry.policy.allowedTags.includes('marquee'));
    });
  });

  describe('frozen nested rules and read-only snapshots', function() {
    it('freezes the published snapshot and its nested rules', function() {
      const snapshot = policy.release(policy.register(baseConfig()));
      assert.ok(Object.isFrozen(snapshot));
      assert.ok(Object.isFrozen(snapshot.allowedTags));
      assert.ok(Object.isFrozen(snapshot.allowedAttributes));
      assert.ok(Object.isFrozen(snapshot.allowedAttributes.img));
    });

    it('freezes the cached original configuration', function() {
      const entry = policy.register(baseConfig());
      assert.ok(Object.isFrozen(entry.policy));
      assert.ok(Object.isFrozen(entry.policy.allowedTags));
      assert.ok(Object.isFrozen(entry.policy.allowedAttributes.img));
    });

    it('cannot be mutated after publication (strict mode throws)', function() {
      const snapshot = policy.release(policy.register(baseConfig()));
      assert.throws(function() {
        'use strict';
        snapshot.allowedTags.push('marquee');
      }, TypeError);
      assert.throws(function() {
        'use strict';
        snapshot.allowedAttributes.img.push('onclick');
      }, TypeError);
    });

    it('mutating the callers original object cannot affect published requests', function() {
      const original = baseConfig();
      const entry = policy.register(original);
      const before = policy.release(entry);

      // Caller mutates their own object after the policy was published.
      original.allowedTags.push('marquee');
      original.allowedAttributes.img.push('onerror');
      original.allowedAttributes.img = null;

      const after = policy.release(entry);
      assert.deepStrictEqual(after, before);
      assert.ok(!after.allowedTags.includes('marquee'));
      assert.deepStrictEqual(after.allowedAttributes.img, [ 'src' ]);
    });

    it('reusing the same initial configuration always starts from the original tags', function() {
      policy.clear();
      const first = sanitizeHtml.policy.allowTags(policy.release(baseConfig()), [ 'marquee' ]);
      assert.ok(first.allowedTags.includes('marquee'));

      const second = policy.release(baseConfig());
      assert.ok(!second.allowedTags.includes('marquee'));
      assert.deepStrictEqual(second.allowedTags, [ 'p', 'img' ]);
      assert.equal(policy.size(), 1);
    });
  });

  describe('policy mutation helpers', function() {
    it('allowTags returns a new frozen snapshot without touching the source', function() {
      const entry = policy.register(baseConfig());
      const snapshot = policy.release(entry);
      const extended = sanitizeHtml.policy.allowTags(snapshot, [ 'marquee' ]);

      assert.notStrictEqual(extended, snapshot);
      assert.ok(extended.allowedTags.includes('marquee'));
      assert.ok(!snapshot.allowedTags.includes('marquee'));
      assert.ok(Object.isFrozen(extended));
      assert.ok(Object.isFrozen(extended.allowedTags));
    });

    it('disallowTags removes tags only on the new snapshot', function() {
      const entry = policy.register(baseConfig());
      const snapshot = policy.release(entry);
      const reduced = sanitizeHtml.policy.disallowTags(snapshot, [ 'img' ]);

      assert.deepStrictEqual(reduced.allowedTags, [ 'p' ]);
      assert.deepStrictEqual(snapshot.allowedTags, [ 'p', 'img' ]);
      assert.equal(
        sanitizeHtml('<p>x</p><img src="y.gif" />', reduced),
        '<p>x</p>'
      );
    });

    it('allowAttributes clones nested attribute rules', function() {
      const entry = policy.register(baseConfig());
      const snapshot = policy.release(entry);
      const extended = sanitizeHtml.policy.allowAttributes(snapshot, 'img', [ 'alt' ]);

      assert.deepStrictEqual(extended.allowedAttributes.img, [ 'src', 'alt' ]);
      assert.deepStrictEqual(snapshot.allowedAttributes.img, [ 'src' ]);
      assert.notStrictEqual(
        extended.allowedAttributes.img,
        snapshot.allowedAttributes.img
      );
      assert.ok(Object.isFrozen(extended.allowedAttributes.img));
      // Cache untouched.
      assert.deepStrictEqual(entry.policy.allowedAttributes.img, [ 'src' ]);
    });

    it('supports the wildcard tag for attribute allowlisting', function() {
      const entry = policy.register(baseConfig());
      const extended = sanitizeHtml.policy.allowAttributes(policy.release(entry), '*', [ 'id' ]);
      assert.deepStrictEqual(extended.allowedAttributes['*'], [ 'id' ]);
    });

    it('accepts a single tag string as well as an array', function() {
      const snapshot = sanitizeHtml.policy.allowTags(
        policy.release(policy.register({ allowedTags: [ 'p' ] })), 'marquee'
      );
      assert.deepStrictEqual(snapshot.allowedTags, [ 'p', 'marquee' ]);
    });

    it('preserves allowedTags:false (allow everything) under tag helpers', function() {
      const open = policy.release(policy.register({ allowedTags: false }));
      const moreTags = sanitizeHtml.policy.allowTags(open, [ 'marquee' ]);
      assert.strictEqual(moreTags.allowedTags, false);
      const fewerTags = sanitizeHtml.policy.disallowTags(open, [ 'marquee' ]);
      assert.strictEqual(fewerTags.allowedTags, false);
      assert.equal(
        sanitizeHtml('<wiggly>x</wiggly>', moreTags),
        '<wiggly>x</wiggly>'
      );
    });

    it('produces functionally identical results to an independent options table', function() {
      const independent = {
        ...baseConfig(),
        allowedTags: [ 'p', 'img', 'marquee' ],
        allowedAttributes: { img: [ 'src', 'data-x' ] }
      };
      const snapshot = sanitizeHtml.policy.allowAttributes(
        sanitizeHtml.policy.allowTags(policy.release(baseConfig()), [ 'marquee' ]),
        'img', [ 'data-x' ]
      );

      assert.equal(
        sanitizeHtml(sample, snapshot),
        sanitizeHtml(sample, independent)
      );
    });
  });

  describe('compatibility: defaults and existing behavior', function() {
    it('does not mutate sanitizeHtml.defaults when a call passes nested options', function() {
      const defaultTagsBefore = sanitizeHtml.defaults.allowedTags.slice();
      const defaultAttrs = JSON.stringify(sanitizeHtml.defaults.allowedAttributes);

      sanitizeHtml('<p>x</p>', {
        allowedAttributes: { p: [ 'class' ] }
      });

      assert.deepStrictEqual(sanitizeHtml.defaults.allowedTags, defaultTagsBefore);
      assert.equal(
        JSON.stringify(sanitizeHtml.defaults.allowedAttributes),
        defaultAttrs
      );
    });

    it('keeps the ordinary default policy unchanged', function() {
      assert.equal(
        sanitizeHtml('<p>ok</p><script>alert(1)</script><b>bold</b>'),
        '<p>ok</p><b>bold</b>'
      );
    });

    it('keeps already-allowed HTML working through a default-based snapshot', function() {
      const snapshot = policy.release(policy.register({}));
      assert.equal(
        sanitizeHtml('<p>ok</p><b>bold</b><marquee>nope</marquee>', snapshot),
        '<p>ok</p><b>bold</b>nope'
      );
    });

    it('preserves false / null / empty-array override semantics', function() {
      const allAllowed = sanitizeHtml('<wiggly worms="x">hi</wiggly>', {
        allowedTags: false,
        allowedAttributes: false
      });
      assert.equal(allAllowed, '<wiggly worms="x">hi</wiggly>');

      const noTags = sanitizeHtml('<p>hi</p>', { allowedTags: [] });
      assert.equal(noTags, 'hi');
    });
  });
});
