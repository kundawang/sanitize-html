const assert = require('assert');
const sanitizeHtml = require('../index.js');

describe('bounded-depth document sanitization', function() {
  const DepthLimitExceededError = sanitizeHtml.DepthLimitExceededError;

  // Build `levels` nested allowed tags with safe text at the core.
  function nestHtml(levels, tag) {
    tag = tag || 'div';
    const opening = '<' + tag + '>';
    const closing = '</' + tag + '>';
    return opening.repeat(levels) +
      'deep-text-' + levels +
      closing.repeat(levels);
  }

  function countOpen(html, tag) {
    return (html.match(new RegExp('<' + tag + '>', 'g')) || []).length;
  }

  function countClose(html, tag) {
    return (html.match(new RegExp('</' + tag + '>', 'g')) || []).length;
  }

  // The fixed input set from the acceptance brief: ordinary nesting, exactly
  // 256 levels of allowed tags (the default boundary), an ultra-deep path,
  // and an independent document that follows it.
  const NORMAL_DOC = '<div><section><h1>Depth gate</h1>' +
    '<p>Normal <b>nesting</b> with <a href="https://example.com/path?x=1">a link</a></p>' +
    '</section></div>';
  const LEVELS_256_DOC = nestHtml(256);
  const ULTRA_DEEP_DOC = nestHtml(4096);
  const AFTER_DOC = '<p>After the deep document <strong>recovers</strong> ' +
    '<a href="https://example.org/safe">safe link</a></p>';

  const FIXED_BATCH = [
    {
      id: 'normal',
      html: NORMAL_DOC
    },
    {
      id: 'levels-256',
      html: LEVELS_256_DOC
    },
    {
      id: 'ultra-deep',
      html: ULTRA_DEEP_DOC
    },
    {
      id: 'after',
      html: AFTER_DOC
    }
  ];
  const BOUND_OPTIONS = { maxDepth: 256 };

  describe('gate 1: correctness and compatibility inside the limit', function() {
    it('keeps ordinary shallow HTML identical to the ordinary entry', function() {
      assert.strictEqual(sanitizeHtml(NORMAL_DOC), NORMAL_DOC);
      assert.strictEqual(
        sanitizeHtml('<div><p>Hello <b>there</b></p></div>'),
        '<div><p>Hello <b>there</b></p></div>'
      );
      // The default entry and an explicit default-bound call agree.
      assert.strictEqual(
        sanitizeHtml(NORMAL_DOC, { maxDepth: 256 }),
        sanitizeHtml(NORMAL_DOC)
      );
    });

    it('accepts exactly 256 allowed levels and matches whole-document cleaning', function() {
      const viaDefaultEntry = sanitizeHtml(LEVELS_256_DOC);
      const viaExplicitBound = sanitizeHtml(LEVELS_256_DOC, BOUND_OPTIONS);
      // Reference: the same document with the hard bound disabled, i.e. the
      // ordinary full-segment clean with no depth rejection.
      const viaUnbounded = sanitizeHtml(LEVELS_256_DOC, { maxDepth: false });

      assert.strictEqual(viaDefaultEntry, viaUnbounded);
      assert.strictEqual(viaExplicitBound, viaUnbounded);
      assert.strictEqual(countOpen(viaDefaultEntry, 'div'), 256);
      assert.strictEqual(countClose(viaDefaultEntry, 'div'), 256);
      assert.ok(viaDefaultEntry.indexOf('deep-text-256') !== -1);
    });

    it('treats the bound as "max accepted levels", like nestingLimit', function() {
      [ 1, 2, 6, 16, 64 ].forEach(function(limit) {
        const atLimit = nestHtml(limit);
        assert.strictEqual(
          sanitizeHtml(atLimit, { maxDepth: limit }),
          sanitizeHtml(atLimit, { maxDepth: false }),
          'exactly ' + limit + ' levels must be accepted'
        );

        const overLimit = nestHtml(limit + 1);
        assert.throws(
          function() {
            sanitizeHtml(overLimit, { maxDepth: limit });
          },
          function(error) {
            return error instanceof DepthLimitExceededError &&
              error.code === 'SANITIZE_HTML_DEPTH_LIMIT_EXCEEDED' &&
              error.limit === limit &&
              error.depth === limit &&
              error.tag === 'div';
          },
          'level ' + (limit + 1) + ' must be rejected at limit ' + limit
        );
      });
    });

    it('rejects the 257th level under the default 256 bound', function() {
      assert.strictEqual(sanitizeHtml.defaults.maxDepth, 256);
      assert.doesNotThrow(function() {
        sanitizeHtml(nestHtml(256));
      });
      assert.throws(function() {
        sanitizeHtml(nestHtml(257));
      }, DepthLimitExceededError);
    });

    it('allows opting out of the hard bound with false or null semantics', function() {
      const deep = nestHtml(257);
      const unbounded = sanitizeHtml(deep, { maxDepth: false });
      assert.strictEqual(countOpen(unbounded, 'div'), 257);
      // null/undefined resolve back to the default ceiling.
      assert.throws(function() {
        sanitizeHtml(deep, { maxDepth: null });
      }, DepthLimitExceededError);
      assert.throws(function() {
        sanitizeHtml(deep, { maxDepth: undefined });
      }, DepthLimitExceededError);
    });

    it('rejects invalid maxDepth configuration with a TypeError before parsing', function() {
      [ 0, -3, 1.5, '256', {}, [] ].forEach(function(bad) {
        assert.throws(function() {
          sanitizeHtml('<p>x</p>', { maxDepth: bad });
        }, TypeError);
      });
    });

    it('keeps the soft nestingLimit behavior unchanged', function() {
      // The two golden cases shipped with the library.
      assert.strictEqual(
        sanitizeHtml(
          '<div><div><div><div><div><div></div></div></div></div></div></div>',
          { nestingLimit: 6 }
        ),
        '<div><div><div><div><div><div></div></div></div></div></div></div>'
      );
      assert.strictEqual(
        sanitizeHtml(
          '<div><div><div><div><div><div><div>nested text</div></div></div></div></div></div></div></div>',
          { nestingLimit: 6 }
        ),
        '<div><div><div><div><div><div>nested text</div></div></div></div></div></div>'
      );
      // nestingLimit strips the excess instead of throwing even when the
      // path is far deeper than the soft limit (and below maxDepth default).
      const soft = sanitizeHtml(nestHtml(20), { nestingLimit: 6 });
      assert.strictEqual(countOpen(soft, 'div'), 6);
      assert.ok(soft.indexOf('deep-text-20') !== -1);
    });

    it('does not change policy output for in-limit documents', function() {
      const cases = [
        {
          name: 'default discard',
          html: '<div><wiggly>kept text</wiggly><p>ok</p></div>',
          options: {}
        },
        {
          name: 'escape mode',
          html: '<div><wiggly>Hello<p>World</p></wiggly></div>',
          options: { disallowedTagsMode: 'escape' }
        },
        {
          name: 'recursive escape',
          html: '<div><wiggly>Hello<p>World</p><tiggly>JS</tiggly></wiggly></div>',
          options: { disallowedTagsMode: 'recursiveEscape' }
        },
        {
          name: 'custom allowlist and attributes',
          html: '<div class="c" id="d"><a href="javascript:bad()" title="t">x</a><span>s</span></div>',
          options: {
            allowedTags: [ 'div', 'a', 'span' ],
            allowedAttributes: {
              div: [ 'class', 'id' ],
              a: [ 'href', 'title' ]
            }
          }
        },
        {
          name: 'transform tags',
          html: nestHtml(3),
          options: {
            maxDepth: 3,
            transformTags: {
              div: function() {
                return {
                  tagName: 'section',
                  attribs: {}
                };
              }
            }
          }
        }
      ];

      cases.forEach(function(testCase) {
        const boundedOptions = Object.assign({}, testCase.options);
        const unboundedOptions = Object.assign({}, testCase.options, { maxDepth: false });
        const bounded = sanitizeHtml(testCase.html, boundedOptions);
        const unbounded = sanitizeHtml(testCase.html, unboundedOptions);
        assert.strictEqual(
          bounded,
          unbounded,
          'policy case "' + testCase.name + '" must match whole-document cleaning'
        );
      });

      // Explicit security golden: javascript: href is removed under the
      // default URL policy while the allowed tag survives.
      assert.strictEqual(
        sanitizeHtml('<a href="javascript:alert(1)">x</a>'),
        '<a>x</a>'
      );
    });
  });

  describe('gate 2: state lifecycle across documents', function() {
    it('throws a typed depth error for the ultra-deep path without a result', function() {
      assert.throws(
        function() {
          sanitizeHtml(ULTRA_DEEP_DOC, BOUND_OPTIONS);
        },
        function(error) {
          return error instanceof DepthLimitExceededError &&
            error.name === 'DepthLimitExceededError' &&
            error.code === 'SANITIZE_HTML_DEPTH_LIMIT_EXCEEDED' &&
            error.limit === 256 &&
            error.depth === 256 &&
            error.tag === 'div';
        }
      );
    });

    it('rejects even a very long ultra-deep path at the ceiling, not at the stack limit', function() {
      const huge = nestHtml(50000);
      const started = Date.now();
      assert.throws(function() {
        sanitizeHtml(huge, BOUND_OPTIONS);
      }, DepthLimitExceededError);
      // The abort happens at level 257; feeding the large input is still fast.
      assert.ok(Date.now() - started < 5000, 'depth rejection should be immediate');
    });

    it('sanitizes the fixed batch with independent per-document outcomes', function() {
      const results = sanitizeHtml.sanitizeDocuments(FIXED_BATCH, BOUND_OPTIONS);

      assert.strictEqual(results.length, FIXED_BATCH.length);
      assert.deepStrictEqual(
        results.map(function(r) {
          return r.index;
        }),
        [ 0, 1, 2, 3 ]
      );
      assert.deepStrictEqual(
        results.map(function(r) {
          return r.id;
        }),
        [ 'normal', 'levels-256', 'ultra-deep', 'after' ]
      );

      const normal = results[0];
      assert.strictEqual(normal.ok, true);
      assert.strictEqual(normal.html, sanitizeHtml(NORMAL_DOC));

      const deep = results[1];
      assert.strictEqual(deep.ok, true);
      assert.strictEqual(
        deep.html,
        sanitizeHtml(LEVELS_256_DOC, { maxDepth: false })
      );
      assert.strictEqual(countOpen(deep.html, 'div'), 256);

      const ultra = results[2];
      assert.strictEqual(ultra.ok, false);
      assert.strictEqual(ultra.code, 'SANITIZE_HTML_DEPTH_LIMIT_EXCEEDED');
      assert.ok(ultra.error instanceof DepthLimitExceededError);
      assert.strictEqual(ultra.error.limit, 256);
      assert.strictEqual(ultra.error.depth, 256);
      // No success payload, and in particular no partial HTML tree.
      assert.strictEqual('html' in ultra, false);

      const after = results[3];
      assert.strictEqual(after.ok, true);
      assert.strictEqual(after.html, AFTER_DOC);
      assert.ok(after.html.indexOf('<strong>recovers</strong>') !== -1);
      assert.ok(after.html.indexOf('href="https://example.org/safe"') !== -1);
    });

    it('starts the depth counter at zero for every following document', function() {
      for (let run = 0; run < 3; run++) {
        const results = sanitizeHtml.sanitizeDocuments(FIXED_BATCH, BOUND_OPTIONS);
        assert.strictEqual(results[1].html, sanitizeHtml(LEVELS_256_DOC, { maxDepth: false }));
        assert.strictEqual(results[2].ok, false);
        assert.strictEqual(results[3].html, AFTER_DOC);

        // Direct interleaving of the throwing document and fresh documents.
        assert.throws(function() {
          sanitizeHtml(ULTRA_DEEP_DOC);
        }, DepthLimitExceededError);
        assert.strictEqual(sanitizeHtml('<p>zero depth</p>'), '<p>zero depth</p>');
        assert.strictEqual(sanitizeHtml(NORMAL_DOC), NORMAL_DOC);
      }
    });

    it('contains arbitrary callback exceptions per document as well', function() {
      const options = {
        onOpenTag: function(name) {
          if (name === 'span') {
            throw new Error('callback failure for this document only');
          }
        }
      };
      const results = sanitizeHtml.sanitizeDocuments([
        {
          id: 'before',
          html: '<p>before</p>'
        },
        {
          id: 'hook-failure',
          html: '<div><span>x</span></div>'
        },
        {
          id: 'after',
          html: '<p>after</p>'
        }
      ], options);

      assert.strictEqual(results[0].ok, true);
      assert.strictEqual(results[0].html, '<p>before</p>');
      assert.strictEqual(results[1].ok, false);
      assert.strictEqual(results[1].code, 'SANITIZE_HTML_FAILED');
      assert.ok(/callback failure/.test(results[1].error.message));
      assert.strictEqual('html' in results[1], false);
      assert.strictEqual(results[2].ok, true);
      assert.strictEqual(results[2].html, '<p>after</p>');

      // The shared options object and the sanitizer defaults are untouched.
      assert.strictEqual(sanitizeHtml.defaults.maxDepth, 256);
      assert.strictEqual(sanitizeHtml('<p>plain</p>'), '<p>plain</p>');
    });

    it('accepts plain HTML strings and never mutates shared options', function() {
      const sharedOptions = { maxDepth: 4 };
      const results = sanitizeHtml.sanitizeDocuments([
        '<p>one</p>',
        nestHtml(9),
        '<p>two</p>'
      ], sharedOptions);

      assert.strictEqual(results[0].ok, true);
      assert.strictEqual(results[0].html, '<p>one</p>');
      assert.strictEqual(results[1].ok, false);
      assert.strictEqual(results[1].code, 'SANITIZE_HTML_DEPTH_LIMIT_EXCEEDED');
      assert.strictEqual(results[1].error.depth, 4);
      assert.strictEqual(results[2].ok, true);
      assert.strictEqual(results[2].html, '<p>two</p>');
      assert.deepStrictEqual(sharedOptions, { maxDepth: 4 });
    });

    it('rejects a non-array document list with a TypeError', function() {
      assert.throws(function() {
        sanitizeHtml.sanitizeDocuments('<p>not a list</p>');
      }, TypeError);
    });
  });
});
