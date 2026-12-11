// Per-document transactional transformation chain for sanitize-html.
//
// A batch cleaning job usually reuses one set of transform callbacks across
// many documents. Those callbacks sometimes keep their own rules, counters
// and caches in shared objects. Without a transaction boundary a document
// that fails halfway through the chain can leave behind partial state:
//   * a tag rewrite performed by an earlier document changes the rule used
//     by the next document;
//   * counter increments and rule-cache entries written before a throw stay
//     visible to later requests;
//   * the caller only notices the error after a half-built HTML string has
//     already been assembled.
//
// TransformChain runs every document through the complete sanitize-html
// transform pipeline (the tag-specific transform and the wildcard `*`
// transform, followed by attribute filtering) inside its own Transaction.
// All mutable chain state touched by a callback is staged on the transaction
// and is published to the chain only when the whole document has been
// sanitized successfully. If a callback throws, rollback discards every
// staged write before the error is rethrown, no HTML is published for that
// document, and the next document starts from the last committed state.
//
// The policy cache is an append-only cache of deep-frozen snapshots: a
// snapshot is stored only after a document commits, so a failed document can
// never publish a policy.

'use strict';

const { isPlainObject } = require('is-plain-object');

// ---------------------------------------------------------------------------
// Configuration cloning / fingerprinting
// ---------------------------------------------------------------------------

// Deep-clone the mergeable parts of a configuration value. Plain objects and
// arrays are duplicated recursively; functions, RegExps, dates and other
// non-plain values are shared by reference because sanitize-html treats them
// as immutable configuration (callbacks are intentionally the same shared
// function instance across documents).
function cloneConfigValue(value) {
  if (Array.isArray(value)) {
    return value.map(cloneConfigValue);
  }
  if (isPlainObject(value)) {
    const copy = {};
    Object.keys(value).forEach(function (key) {
      copy[key] = cloneConfigValue(value[key]);
    });
    return copy;
  }
  return value;
}

// Merge two configuration objects with the historical Object.assign
// semantics: every key present on `override` replaces the matching key on
// `base` wholesale (including `false`, `null`, `undefined` and empty arrays).
// Both sides are cloned first, so the result shares no plain object or array
// reference with either argument.
function mergeOptions(base, override) {
  const result = {};
  const source = isPlainObject(base) ? base : {};
  Object.keys(source).forEach(function (key) {
    result[key] = cloneConfigValue(source[key]);
  });
  if (isPlainObject(override)) {
    Object.keys(override).forEach(function (key) {
      result[key] = cloneConfigValue(override[key]);
    });
  }
  return result;
}

// Recursively freeze every plain object and array reachable from `value`.
// Functions and RegExps are left untouched and remain safely shareable.
function deepFreeze(value) {
  if (Array.isArray(value)) {
    value.forEach(deepFreeze);
    return Object.freeze(value);
  }
  if (isPlainObject(value)) {
    Object.keys(value).forEach(function (key) {
      deepFreeze(value[key]);
    });
    return Object.freeze(value);
  }
  return value;
}

// Stable structural identity token for a configuration. Two independently
// built but structurally identical configurations share a cache entry;
// functions are identified by reference (their own id map) and RegExps by
// source and flags. The function check must happen before the generic
// object/JSON branch: `typeof function() {} === 'object'` is false, but
// JSON.stringify on a function yields undefined, so ordering matters.
function fingerprint(value, functionIds) {
  const ids = functionIds || globalFunctionIds;
  if (typeof value === 'function') {
    let id = ids.get(value);
    if (!id) {
      id = nextFunctionId++;
      ids.set(value, id);
    }
    return '[function ' + (value.name || 'anonymous') + '#' + id + ']';
  }
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (value instanceof RegExp) {
    return '[regexp ' + value.source + '/' + value.flags + ']';
  }
  if (Array.isArray(value)) {
    return '[' + value.map(function (item) {
      return fingerprint(item, ids);
    }).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map(function (key) {
    return JSON.stringify(key) + ':' + fingerprint(value[key], ids);
  }).join(',') + '}';
}

// Module-level identity map used by the standalone fingerprint() helper.
// Chains keep their own map so cache identity is scoped to the chain.
const globalFunctionIds = new WeakMap();
let nextFunctionId = 1;

// ---------------------------------------------------------------------------
// Document descriptor normalization
// ---------------------------------------------------------------------------

function normalizeDocument(input, index) {
  if (input == null) {
    return {
      id: 'doc-' + index,
      event: 'doc-' + index,
      html: ''
    };
  }
  if (typeof input === 'string' || typeof input === 'number') {
    const label = 'doc-' + index;
    return {
      id: label,
      event: label,
      html: String(input)
    };
  }
  const id = input.id != null ? String(input.id) : 'doc-' + index;
  // Preserve every caller-supplied field (for example a `fail` flag or any
  // document metadata the shared callback reads through tx.document) while
  // normalizing the canonical fields used by the chain.
  return Object.assign({}, input, {
    id: id,
    event: input.event != null ? String(input.event) : id,
    html: input.html == null ? '' : String(input.html),
    options: isPlainObject(input.options) ? input.options : null,
    config: isPlainObject(input.config) ? input.config : null
  });
}

// ---------------------------------------------------------------------------
// Transaction
// ---------------------------------------------------------------------------

// One document's unit of work. A callback receives the transaction as its
// third argument: `transformTags.tag = function (tagName, attribs, tx)`.
// All writes made through the transaction are staged until commit(); a
// failure triggers rollback() which discards them.
function Transaction(chain, descriptor) {
  this.chain = chain;
  this.document = descriptor;
  // Per-document working copy of the tag-name-keyed configuration the
  // callbacks read (`tx.config[tagName]`). It is a clone of the chain's
  // committed baseline (or of a document-specific override), so mutating it
  // during the document can never reach another document or the cache.
  this.config = cloneConfigValue(
    descriptor.config || chain.config || {}
  );
  // Document-scoped temporary state (temporary attributes keyed by name).
  this.temp = new Map();
  // Staged counter deltas: name -> accumulated increment for this document.
  this.counterDeltas = new Map();
  // Staged rule-cache writes: key -> value.
  this.ruleWrites = new Map();
  this.settled = false;
  this.committed = false;
  this.rolledBack = false;
  this.error = null;
}

Transaction.prototype.tempSet = function (key, value) {
  this.temp.set(key, value);
  return value;
};

Transaction.prototype.tempGet = function (key) {
  return this.temp.has(key) ? this.temp.get(key) : undefined;
};

// Increment a transactional counter by `delta` (default 1) and return the
// value visible inside this transaction (committed chain value plus the
// staged delta).
Transaction.prototype.counter = function (name, delta) {
  const step = arguments.length < 2 ? 1 : delta;
  const current = this.counterDeltas.get(name) || 0;
  this.counterDeltas.set(name, current + step);
  return (this.chain.counters.get(name) || 0) + current + step;
};

Transaction.prototype.getCounter = function (name) {
  return (this.chain.counters.get(name) || 0) +
    (this.counterDeltas.get(name) || 0);
};

// Transactional rule cache: reads see this document's staged writes first,
// then the chain's committed entries. Writes are staged until commit.
Transaction.prototype.cacheGet = function (key) {
  if (this.ruleWrites.has(key)) {
    return this.ruleWrites.get(key);
  }
  return this.chain.ruleCache.get(key);
};

Transaction.prototype.cacheSet = function (key, value) {
  this.ruleWrites.set(key, value);
  return value;
};

// Publish every staged write to the chain's committed stores. Called only
// after sanitize-html returned a complete output string.
Transaction.prototype.commit = function () {
  if (this.settled) {
    return;
  }
  this.settled = true;
  this.committed = true;
  const chain = this.chain;
  this.counterDeltas.forEach(function (delta, name) {
    chain.counters.set(name, (chain.counters.get(name) || 0) + delta);
  });
  this.ruleWrites.forEach(function (value, key) {
    chain.ruleCache.set(key, value);
  });
  // Temporary state and the per-document config copy never become shared
  // state; release them. The produced HTML already carries any attributes.
  this.temp.clear();
  this.counterDeltas.clear();
  this.ruleWrites.clear();
  this.config = null;
};

// Discard all staged writes. The chain stores were never mutated, so this is
// the cleanup point the caller runs before the original error is rethrown.
Transaction.prototype.rollback = function (error) {
  if (this.settled) {
    return;
  }
  this.settled = true;
  this.rolledBack = true;
  this.error = error || null;
  this.temp.clear();
  this.counterDeltas.clear();
  this.ruleWrites.clear();
  this.config = null;
};

// ---------------------------------------------------------------------------
// TransformChain
// ---------------------------------------------------------------------------

function TransformChain(options, deps) {
  deps = deps || {};
  // Shared sanitize-html options (including the shared transformTags
  // callbacks). Snapshot and deep-clone at construction so the caller's
  // later mutation of nested rule arrays/objects cannot reach the chain;
  // each document additionally receives its own isolated clone. Functions
  // and RegExps (the shared callbacks and matchers) stay shared by reference.
  this.baseOptions = mergeOptions(isPlainObject(options) ? options : {}, null);
  // The same-named, tag-keyed rule configuration callbacks read via tx.config.
  // Snapshot and freeze it so the caller's later mutations cannot affect the
  // chain and a failed document's clones cannot write back.
  this.config = deepFreeze(cloneConfigValue(deps.config || this.baseOptions.chainConfig || {}));
  // Committed policy snapshots: fingerprint -> deep-frozen options snapshot.
  this.policyCache = new Map();
  // Committed rule cache entries produced by successful documents.
  this.ruleCache = new Map();
  // Committed counters.
  this.counters = new Map();
  // Per-chain function identity map for policy fingerprints.
  this.functionIds = new Map();
  // Optional injected sanitizeHtml (used when index.js wires the API).
  this._sanitizeHtml = deps.sanitizeHtml || null;
  this._docSeq = 0;
  this.stats = {
    documents: 0,
    fulfilled: 0,
    rejected: 0,
    committed: 0,
    rolledBack: 0
  };
}

TransformChain.prototype._getSanitizeHtml = function () {
  if (this._sanitizeHtml) {
    return this._sanitizeHtml;
  }
  // Lazy require keeps transform-chain free of a load-time cycle with
  // index.js (which requires this module to expose the chain API).
  // eslint-disable-next-line global-require
  this._sanitizeHtml = require('./index.js');
  return this._sanitizeHtml;
};

// Cache (and freeze) an explicit baseline policy. Returns the frozen
// snapshot stored in the cache. Only known-good policies are registered.
TransformChain.prototype.registerPolicy = function (policy) {
  const snapshot = deepFreeze(cloneConfigValue(isPlainObject(policy) ? policy : {}));
  const key = fingerprint(snapshot, this.functionIds);
  if (!this.policyCache.has(key)) {
    this.policyCache.set(key, snapshot);
  }
  return {
    key: key,
    policy: this.policyCache.get(key)
  };
};

// Store a committed snapshot of the effective options of a successful
// document. Returns the cache key.
TransformChain.prototype._commitPolicySnapshot = function (effectiveOptions) {
  const key = fingerprint(effectiveOptions, this.functionIds);
  if (!this.policyCache.has(key)) {
    this.policyCache.set(key, deepFreeze(cloneConfigValue(effectiveOptions)));
  }
  return key;
};

TransformChain.prototype.getCounter = function (name) {
  return this.counters.get(name) || 0;
};

// Number of committed entries in each store, for diagnostics and tests.
TransformChain.prototype.size = function () {
  return {
    policies: this.policyCache.size,
    rules: this.ruleCache.size,
    counters: this.counters.size
  };
};

// Drop all committed chain state and reset statistics. Per-document
// transactions that already settled are unaffected.
TransformChain.prototype.clear = function () {
  this.policyCache.clear();
  this.ruleCache.clear();
  this.counters.clear();
  this.stats = {
    documents: 0,
    fulfilled: 0,
    rejected: 0,
    committed: 0,
    rolledBack: 0
  };
  return this;
};

// Execute one document through the full transform chain inside a
// transaction. Accepts an HTML string/number, a document descriptor
// `{ id, event, html, options, config }`, or `(html, options)`.
// Returns the sanitized HTML string. Throws the callback/parser error after
// the transaction has been rolled back and all staged state discarded.
TransformChain.prototype.runDocument = function (input, docOptions) {
  return this._runDescriptor(this._normalizeInput(input, docOptions));
};

// Normalize the public call forms into one descriptor per document.
TransformChain.prototype._normalizeInput = function (input, docOptions) {
  let descriptor;
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    descriptor = normalizeDocument(input, this._docSeq++);
    if (docOptions && isPlainObject(docOptions) && !descriptor.options) {
      descriptor.options = docOptions;
    }
  } else {
    descriptor = normalizeDocument(input, this._docSeq++);
    if (docOptions && isPlainObject(docOptions)) {
      descriptor.options = docOptions;
    }
  }
  return descriptor;
};

// Run an already-normalized descriptor in its own transaction. This is the
// single execution path used by both runDocument and runBatch, so a batch
// document's identity is the same object the callbacks see as tx.document.
TransformChain.prototype._runDescriptor = function (descriptor) {
  const tx = new Transaction(this, descriptor);
  // Per-document private options: chain defaults cloned, document overrides
  // replace whole keys (same semantics as sanitizeHtml's own merge). The
  // shared transform callbacks stay the same function references.
  const effectiveOptions = mergeOptions(this.baseOptions, descriptor.options);
  const sanitizeHtml = this._getSanitizeHtml();

  let html;
  try {
    // The fourth argument is the transaction handle handed to transform
    // callbacks by index.js.
    html = sanitizeHtml(descriptor.html, effectiveOptions, undefined, tx);
  } catch (error) {
    // Cleanup happens here, before the error reaches the caller.
    tx.rollback(error);
    this.stats.documents++;
    this.stats.rejected++;
    this.stats.rolledBack++;
    throw error;
  }

  // Whole document succeeded: publish the policy snapshot and staged state.
  this._commitPolicySnapshot(effectiveOptions);
  tx.commit();
  this.stats.documents++;
  this.stats.fulfilled++;
  this.stats.committed++;
  return html;
};

// Execute a fixed ordered batch of documents. Documents are processed
// sequentially so interleaving order is deterministic. Each document gets
// its own transaction; a failure is captured as a rejected result carrying
// the original error and NO html, while later documents still run against
// the last committed chain state.
TransformChain.prototype.runBatch = function (documents) {
  const list = Array.isArray(documents) ? documents : [ documents ];
  const results = [];
  for (let index = 0; index < list.length; index++) {
    // Normalize once and hand that exact descriptor to the transaction.
    const descriptor = normalizeDocument(list[index], index);
    try {
      const html = this._runDescriptor(descriptor);
      results.push({
        index: index,
        id: descriptor.id,
        status: 'fulfilled',
        html: html
      });
    } catch (error) {
      results.push({
        index: index,
        id: descriptor.id,
        status: 'rejected',
        html: null,
        error: error
      });
    }
  }
  return {
    results: results,
    fulfilled: results.filter(function (result) {
      return result.status === 'fulfilled';
    }),
    rejected: results.filter(function (result) {
      return result.status === 'rejected';
    })
  };
};

// Factory used by index.js and by tests.
function createTransformChain(options, deps) {
  return new TransformChain(options, deps);
}

module.exports = {
  cloneConfigValue: cloneConfigValue,
  mergeOptions: mergeOptions,
  deepFreeze: deepFreeze,
  fingerprint: fingerprint,
  Transaction: Transaction,
  TransformChain: TransformChain,
  createTransformChain: createTransformChain
};
