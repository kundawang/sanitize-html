'use strict';

const assert = require('assert');
const sanitizeHtml = require('../index.js');

// ---------------------------------------------------------------------------
// Fixed cross-content-model sample.
//
// It exercises every boundary named in the task: an SVG script hidden behind
// a namespace prefix and letter case, event-handler attributes on SVG and on
// HTML-integration content, an SVG foreignObject with nested HTML, MathML
// resources (a URL-bearing <mi>, <annotation> and a prefixed
// <annotation-xml>), legal inline graphics, same-named HTML/SVG tags
// (title / a / style / script) and an unknown namespace fragment.
// ---------------------------------------------------------------------------
const FIXED_SAMPLE = [
  '<p>HTML段落</p>',
  '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 100 100" width="100" height="100">',
  '<svg:script xmlns:svg="http://www.w3.org/2000/svg">alert(1)</svg:script>',
  '<SCRIPT>alert(2)</SCRIPT>',
  '<g id="g1" transform="translate(10,10)">',
  '<circle cx="10" cy="10" r="5" fill="red" onclick="steal()" onload="x"/>',
  '<path d="M0 0 L10 10" stroke="#000"/>',
  '<title>SVG标题</title><desc>SVG描述</desc>',
  '<a href="/safe" xlink:href="/xl" target="_blank">SVG链接</a>',
  '<foreignObject width="10" height="10"><div xmlns="http://www.w3.org/1999/xhtml"><p>内嵌</p><img src="x.png" onerror="bad()"/></div></foreignObject>',
  '</g>',
  '<defs><linearGradient id="grad1" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="blue"/></linearGradient></defs>',
  '</svg>',
  '<math xmlns="http://www.w3.org/1998/Math/MathML">',
  '<mi mathvariant="italic" href="https://example.com/m">x</mi>',
  '<mn>1</mn><mo>+</mo><mtext>等于</mtext>',
  '<mstyle mathcolor="red"><msup><mi>y</mi><mn>2</mn></msup></mstyle>',
  '<annotation encoding="application/x-tex">x^2</annotation>',
  '<math:annotation-xml xmlns:math="http://www.w3.org/1998/Math/MathML" encoding="text/html"><mrow><mi>z</mi></mrow></math:annotation-xml>',
  '</math>',
  '<title>HTML标题</title>',
  '<style>body{color:red}</style>',
  '<a href="/html">HTML链接</a>',
  '<script>alert(3)</script>',
  '<foo:unknown xmlns:foo="https://unknown.example/ns"><foo:child>未知文本</foo:child></foo:unknown>',
  '<x:danger>未绑定前缀</x:danger>'
].join('');

// The independent policy table: a tenant that permits a curated set of HTML,
// SVG and MathML elements and their safe presentation/resource attributes.
// It is a plain sanitize-html options object, independently written from the
// implementation under test.
const GRAPHICS_POLICY = {
  allowedTags: [
    'p', 'div', 'span', 'a', 'title', 'desc',
    'svg', 'g', 'defs', 'use', 'path', 'circle', 'rect', 'line',
    'ellipse', 'polygon', 'polyline',
    'lineargradient', 'radialgradient', 'stop', 'foreignobject',
    'math', 'mi', 'mo', 'mn', 'ms', 'mtext', 'mrow', 'msup', 'msub',
    'msubsup', 'mfrac', 'mstyle',
    'annotation', 'annotation-xml'
  ],
  allowedAttributes: {
    '*': [ 'id', 'class' ],
    svg: [ 'xmlns', 'xmlns:xlink', 'viewBox', 'width', 'height', 'version' ],
    g: [ 'transform' ],
    path: [ 'd', 'fill', 'stroke', 'stroke-width', 'stroke-linecap' ],
    circle: [ 'cx', 'cy', 'r', 'fill', 'stroke' ],
    rect: [ 'x', 'y', 'width', 'height', 'rx', 'fill' ],
    line: [ 'x1', 'y1', 'x2', 'y2', 'stroke', 'stroke-width' ],
    ellipse: [ 'cx', 'cy', 'rx', 'ry', 'fill' ],
    polygon: [ 'points', 'fill', 'stroke' ],
    polyline: [ 'points', 'fill', 'stroke' ],
    lineargradient: [ 'id', 'x1', 'y1', 'x2', 'y2', 'gradientTransform' ],
    radialgradient: [ 'id', 'cx', 'cy', 'r', 'gradientTransform' ],
    stop: [ 'offset', 'stop-color', 'stop-opacity' ],
    a: [ 'href', 'xlink:href', 'target', 'rel' ],
    title: [],
    desc: [],
    foreignobject: [ 'x', 'y', 'width', 'height' ],
    div: [ 'xmlns' ],
    p: [],
    math: [ 'xmlns', 'display' ],
    mi: [ 'mathvariant', 'href' ],
    mstyle: [ 'mathcolor' ],
    annotation: [ 'encoding' ],
    'annotation-xml': [ 'encoding', 'xmlns:math' ]
  },
  allowedSchemes: [ 'http', 'https', 'mailto' ],
  allowedSchemesAppliedToAttributes: [ 'href', 'src', 'cite' ],
  disallowedTagsMode: 'discard'
};

// Byte-exact result required by the independent policy table. Every allowed
// graphics element and safe attribute survives; every script, event handler,
// dangerous URL and unknown-namespace marker is gone.
const EXPECTED_FIXED_OUTPUT = '<p>HTML段落</p>' +
  '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewbox="0 0 100 100" width="100" height="100">' +
  '<g id="g1" transform="translate(10,10)">' +
  '<circle cx="10" cy="10" r="5" fill="red"></circle>' +
  '<path d="M0 0 L10 10" stroke="#000"></path>' +
  '<title>SVG标题</title><desc>SVG描述</desc>' +
  '<a href="/safe" xlink:href="/xl" target="_blank">SVG链接</a>' +
  '<foreignobject width="10" height="10"><div xmlns="http://www.w3.org/1999/xhtml"><p>内嵌</p></div></foreignobject>' +
  '</g>' +
  '<defs><lineargradient id="grad1" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="blue"></stop></lineargradient></defs>' +
  '</svg>' +
  '<math xmlns="http://www.w3.org/1998/Math/MathML">' +
  '<mi mathvariant="italic" href="https://example.com/m">x</mi>' +
  '<mn>1</mn><mo>+</mo><mtext>等于</mtext>' +
  '<mstyle mathcolor="red"><msup><mi>y</mi><mn>2</mn></msup></mstyle>' +
  '<annotation encoding="application/x-tex">x^2</annotation>' +
  '<math:annotation-xml xmlns:math="http://www.w3.org/1998/Math/MathML" encoding="text/html"><mrow><mi>z</mi></mrow></math:annotation-xml>' +
  '</math>' +
  '<title>HTML标题</title>' +
  '<a href="/html">HTML链接</a>未知文本未绑定前缀';

describe('cross-content-model tag determination (SVG/MathML)', function() {
  it('matches the independent policy table byte for byte on the fixed sample', function() {
    const output = sanitizeHtml(FIXED_SAMPLE, GRAPHICS_POLICY);
    assert.strictEqual(output, EXPECTED_FIXED_OUTPUT);
  });

  it('removes every SVG/HTML script spelling and its content', function() {
    const output = sanitizeHtml(FIXED_SAMPLE, GRAPHICS_POLICY);
    assert.ok(!/<script/i.test(output), 'no script tag may survive: ' + output);
    assert.ok(!/<svg:script/i.test(output), 'prefixed script may not survive: ' + output);
    assert.ok(!/alert\([123]\)/.test(output), 'script body may not leak: ' + output);
  });

  it('strips every event-handler attribute across content models', function() {
    const output = sanitizeHtml(FIXED_SAMPLE, GRAPHICS_POLICY);
    assert.ok(!/\son[a-z]+\s*=/i.test(output), 'no event attribute may survive: ' + output);
    assert.ok(!/onclick|onload|onerror/i.test(output), 'handler names may not survive: ' + output);
  });

  it('never emits the unknown namespace markers of the failing fragment', function() {
    const output = sanitizeHtml(FIXED_SAMPLE, GRAPHICS_POLICY);
    assert.ok(!/foo:unknown|foo:child|x:danger/.test(output), 'unknown qualified tags: ' + output);
    assert.ok(!/unknown\.example\/ns/.test(output), 'unknown namespace URI: ' + output);
  });

  it('preserves the legal inline graphics and their safe attributes and text', function() {
    const output = sanitizeHtml(FIXED_SAMPLE, GRAPHICS_POLICY);
    assert.ok(output.indexOf('<svg') === 0 || output.indexOf('<p>HTML段落</p><svg') === 0);
    assert.ok(output.indexOf('<circle cx="10" cy="10" r="5" fill="red">') !== -1);
    assert.ok(output.indexOf('<path d="M0 0 L10 10" stroke="#000">') !== -1);
    assert.ok(output.indexOf('<stop offset="0%" stop-color="blue">') !== -1);
    assert.ok(output.indexOf('<title>SVG标题</title>') !== -1);
    assert.ok(output.indexOf('<desc>SVG描述</desc>') !== -1);
    assert.ok(output.indexOf('SVG链接') !== -1);
    assert.ok(output.indexOf('<foreignobject width="10" height="10">') !== -1);
    assert.ok(output.indexOf('<p>内嵌</p>') !== -1);
  });

  it('keeps MathML resources and the prefixed annotation boundary', function() {
    const output = sanitizeHtml(FIXED_SAMPLE, GRAPHICS_POLICY);
    assert.ok(output.indexOf('<math xmlns="http://www.w3.org/1998/Math/MathML">') !== -1);
    assert.ok(output.indexOf('<mi mathvariant="italic" href="https://example.com/m">x</mi>') !== -1);
    assert.ok(output.indexOf('<annotation encoding="application/x-tex">x^2</annotation>') !== -1);
    assert.ok(output.indexOf(
      '<math:annotation-xml xmlns:math="http://www.w3.org/1998/Math/MathML" encoding="text/html">' +
      '<mrow><mi>z</mi></mrow></math:annotation-xml>'
    ) !== -1);
  });

  it('does not merge same-named HTML and external-model tags', function() {
    const output = sanitizeHtml(FIXED_SAMPLE, GRAPHICS_POLICY);
    // Both <title> elements survive, each in its own model position.
    assert.strictEqual((output.match(/<title>/g) || []).length, 2);
    assert.ok(output.indexOf('<title>SVG标题</title>') < output.indexOf('</svg>'));
    assert.ok(output.indexOf('<title>HTML标题</title>') > output.indexOf('</math>'));
    // The HTML <style> is a vulnerable non-text tag and is removed with its body;
    // no HTML stylesheet text may be emitted.
    assert.ok(!/<style/i.test(output));
    assert.ok(output.indexOf('body{color:red}') === -1);
    // The two <a> elements keep their model-appropriate safe attributes.
    assert.ok(output.indexOf('<a href="/safe" xlink:href="/xl" target="_blank">SVG链接</a>') !== -1);
    assert.ok(output.indexOf('<a href="/html">HTML链接</a>') !== -1);
  });

  it('keeps ordinary HTML cleaning unchanged under the library defaults', function() {
    assert.strictEqual(
      sanitizeHtml('<p>ok</p><script>alert(1)</script><b>bold</b>'),
      '<p>ok</p><b>bold</b>'
    );
    assert.strictEqual(
      sanitizeHtml('<A HREF="http://google.com">google</a><a href="javascript:alert(0)">x</a>'),
      '<a href="http://google.com">google</a><a>x</a>'
    );
  });
});

describe('tag spelling determination: case, prefixes and self-closing', function() {
  it('recognizes a prefixed script as script and drops its content when disallowed', function() {
    const out = sanitizeHtml(
      '<svg xmlns="http://www.w3.org/2000/svg"><svg:script xmlns:svg="http://www.w3.org/2000/svg">alert(1)</svg:script></svg>',
      {
        allowedTags: [ 'svg', 'circle' ],
        allowedAttributes: {
          svg: [ 'xmlns' ],
          circle: [ 'cx' ]
        }
      }
    );
    assert.strictEqual(out, '<svg xmlns="http://www.w3.org/2000/svg"></svg>');
  });

  it('recognizes case-varied script spellings with the default lowercasing parser', function() {
    assert.strictEqual(
      sanitizeHtml('<SVG><SCRIPT>alert(1)</SCRIPT><CIRCLE CX="1"/></SVG>', {
        allowedTags: [ 'svg', 'circle' ],
        allowedAttributes: { circle: [ 'cx' ] }
      }),
      '<svg><circle cx="1"></circle></svg>'
    );
  });

  it('matches policy keys case-insensitively when case preservation is enabled', function() {
    const out = sanitizeHtml('<SVG VIEWBOX="0 0 1 1"><CIRCLE CX="1" R="2" ONCLICK="x"/></SVG>', {
      allowedTags: [ 'svg', 'circle' ],
      allowedAttributes: {
        svg: [ 'viewBox' ],
        circle: [ 'cx', 'r' ]
      },
      parser: {
        lowerCaseTags: false,
        lowerCaseAttributeNames: false
      }
    });
    assert.strictEqual(out, '<SVG VIEWBOX="0 0 1 1"><CIRCLE CX="1" R="2"></CIRCLE></SVG>');
  });

  it('normalizes self-closing foreign graphics without losing attributes', function() {
    const out = sanitizeHtml('<svg><circle cx="1" cy="2" r="3" fill="red"/></svg>', {
      allowedTags: [ 'svg', 'circle' ],
      allowedAttributes: { circle: [ 'cx', 'cy', 'r', 'fill' ] }
    });
    assert.strictEqual(out, '<svg><circle cx="1" cy="2" r="3" fill="red"></circle></svg>');
  });

  it('covers namespace-prefixed URL attributes with the scheme policy', function() {
    assert.strictEqual(
      sanitizeHtml('<svg><a xlink:href="javascript:alert(1)"><text>x</text></a></svg>', {
        allowedTags: [ 'svg', 'a', 'text' ],
        allowedAttributes: { a: [ 'xlink:href' ] }
      }),
      '<svg><a><text>x</text></a></svg>'
    );
    assert.strictEqual(
      sanitizeHtml('<svg><a xlink:href="https://example.com/"><text>x</text></a></svg>', {
        allowedTags: [ 'svg', 'a', 'text' ],
        allowedAttributes: { a: [ 'xlink:href' ] }
      }),
      '<svg><a xlink:href="https://example.com/"><text>x</text></a></svg>'
    );
    // Case-folded prefixed scheme check as well.
    const upper = sanitizeHtml('<SVG><A XLINK:HREF="JaVaScRiPt:alert(1)">x</A></SVG>', {
      allowedTags: [ 'svg', 'a' ],
      allowedAttributes: { a: [ 'xlink:href' ] },
      parser: {
        lowerCaseTags: false,
        lowerCaseAttributeNames: false
      }
    });
    assert.ok(!/javascript/i.test(upper), upper);
    assert.strictEqual(upper, '<SVG><A>x</A></SVG>');
  });

  it('checks MathML href resources against allowed schemes', function() {
    assert.strictEqual(
      sanitizeHtml('<math><mi href="javascript:alert(1)">x</mi></math>', {
        allowedTags: [ 'math', 'mi' ],
        allowedAttributes: { mi: [ 'href' ] }
      }),
      '<math><mi>x</mi></math>'
    );
  });

  it('honors an explicit model-qualified policy key without merging models', function() {
    const out = sanitizeHtml('<svg:title xmlns:svg="http://www.w3.org/2000/svg">T</svg:title>', {
      allowedTags: [ 'svg:title' ],
      allowedAttributes: { 'svg:title': [ 'xmlns:svg' ] }
    });
    assert.strictEqual(out, '<svg:title xmlns:svg="http://www.w3.org/2000/svg">T</svg:title>');

    // A flat `title` rule governs the unprefixed HTML title but an unknown
    // namespace prefix cannot ride on the local name.
    const mixed = sanitizeHtml(
      '<title>html</title><foo:title xmlns:foo="urn:unknown">x</foo:title>',
      {
        allowedTags: [ 'title' ],
        allowedAttributes: { title: [] }
      }
    );
    assert.strictEqual(mixed, '<title>html</title>x');
    assert.ok(!/foo:title/.test(mixed));
  });

  it('escapes markup inside an allowed style element in an SVG model', function() {
    const out = sanitizeHtml('<svg><style>.a{content:"<"}</style><rect/></svg>', {
      allowedTags: [ 'svg', 'style', 'rect' ],
      allowedAttributes: {
        svg: [],
        style: [],
        rect: []
      },
      allowVulnerableTags: true
    });
    assert.ok(out.indexOf('<style>.a{content:"\\3c "}</style>') !== -1, out);
    assert.ok(out.indexOf('<rect></rect>') !== -1);
  });
});

describe('unknown namespaces and state lifecycle', function() {
  it('converts unknown-namespace markup to text under escape mode deterministically', function() {
    const out = sanitizeHtml(
      '<foo:bar xmlns:foo="urn:unknown"><foo:baz>x</foo:baz></foo:bar>',
      {
        allowedTags: [ 'p' ],
        allowedAttributes: {},
        disallowedTagsMode: 'escape'
      }
    );
    assert.strictEqual(
      out,
      '&lt;foo:bar&gt;&lt;foo:baz&gt;x&lt;/foo:baz&gt;&lt;/foo:bar&gt;'
    );
    assert.ok(!/<foo:/.test(out));
  });

  it('does not let an unknown namespace enter through a local-name allowlist', function() {
    const out = sanitizeHtml('<foo:bar xmlns:foo="urn:unknown">x</foo:bar>', {
      allowedTags: [ 'bar' ],
      allowedAttributes: {}
    });
    assert.strictEqual(out, 'x');
    assert.ok(!/foo:bar|urn:unknown/.test(out));
  });

  it('retries the corrected fragment with the same policy and isolates documents', function() {
    const policy = {
      allowedTags: GRAPHICS_POLICY.allowedTags.slice(),
      allowedAttributes: JSON.parse(JSON.stringify(GRAPHICS_POLICY.allowedAttributes)),
      allowedSchemes: GRAPHICS_POLICY.allowedSchemes.slice(),
      allowedSchemesAppliedToAttributes: GRAPHICS_POLICY.allowedSchemesAppliedToAttributes.slice(),
      disallowedTagsMode: 'discard'
    };
    const policySnapshot = JSON.stringify(policy);

    // The failing fragment rejects the unknown namespace but keeps the rest.
    const first = sanitizeHtml(FIXED_SAMPLE, policy);
    assert.strictEqual(first, EXPECTED_FIXED_OUTPUT);

    // Correct the bad external fragment (replace the unknown namespace block
    // with ordinary allowed HTML) and retry with the SAME policy object.
    const corrected = FIXED_SAMPLE
      .replace('<foo:unknown xmlns:foo="https://unknown.example/ns"><foo:child>未知文本</foo:child></foo:unknown>', '')
      .replace('<x:danger>未绑定前缀</x:danger>', '<p>修正片段</p>');
    const retried = sanitizeHtml(corrected, policy);
    assert.ok(retried.indexOf('<p>修正片段</p>') !== -1);
    assert.ok(!/foo:|x:danger|unknown\.example/.test(retried));

    // Re-running the original fixed sample with the same policy is identical:
    // no per-document skip depth, counter or cache leaked.
    assert.strictEqual(sanitizeHtml(FIXED_SAMPLE, policy), first);
    assert.strictEqual(sanitizeHtml(FIXED_SAMPLE, policy), EXPECTED_FIXED_OUTPUT);

    // The policy object itself is untouched by every call.
    assert.strictEqual(JSON.stringify(policy), policySnapshot);
  });

  it('keeps interleaved documents independent', function() {
    const strict = {
      allowedTags: [ 'p' ],
      allowedAttributes: {}
    };
    const bad = '<svg:script xmlns:svg="http://www.w3.org/2000/svg">alert(1)</svg:script><p>bad</p>';
    const good = '<p>good</p>';

    assert.strictEqual(sanitizeHtml(bad, strict), '<p>bad</p>');
    assert.strictEqual(sanitizeHtml(good, strict), '<p>good</p>');
    assert.strictEqual(sanitizeHtml(bad, strict), '<p>bad</p>');
    assert.strictEqual(sanitizeHtml(good, strict), '<p>good</p>');
  });

  it('a throwing call leaves the same policy usable for the next document', function() {
    const policy = {
      allowedTags: [ 'p' ],
      allowedAttributes: { p: [ 'style' ] },
      parseStyleAttributes: false,
      allowedStyles: { p: [ /color/ ] }
    };
    assert.throws(function() {
      sanitizeHtml('<p style="color:red">x</p>', policy);
    }, /allowedStyles option cannot be used together with parseStyleAttributes: false/);
    // Recovery document with the very same policy object.
    assert.strictEqual(sanitizeHtml('<p>recovered</p>', policy), '<p>recovered</p>');
    assert.ok(!policy.allowedTags.includes('svg'));
  });

  it('produces identical results for repeated calls with a fresh policy copy', function() {
    const a = sanitizeHtml(FIXED_SAMPLE, GRAPHICS_POLICY);
    const b = sanitizeHtml(FIXED_SAMPLE, GRAPHICS_POLICY);
    assert.strictEqual(a, b);
    assert.strictEqual(a, EXPECTED_FIXED_OUTPUT);
  });
});
