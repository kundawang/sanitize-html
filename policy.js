// Per-request policy snapshots.
//
// A policy is the sanitize-html configuration a single request runs with.
// Tenants often start from the same initial configuration (for instance the
// library defaults), so that configuration is cached. The cache never stores
// a request's working copy, however:
//
//   * the cached entry is a deep-frozen snapshot of the *original*
//     configuration, which therefore cannot be mutated by any request or by
//     the caller handing the configuration in;
//   * every request receives its own deep clone (`release`), and changes made
//     to that request (extra allowed tags, etc.) never reach the cache or any
//     other request;
//   * a failed or modified request can be retried (`retry`) from a fresh
//     clone of the untouched original configuration.

const { isPlainObject } = require('is-plain-object');

// Non-enumerable marker used to remember which cached original a snapshot was
// derived from. It survives Object.keys-based cloning and deep-freezing while
// staying invisible to fingerprinting and to sanitize-html itself.
const KEY = Symbol.for('sanitizeHtml.policy.key');

// Cache entries keyed by the structural fingerprint of an initial
// configuration. An entry is `{ key, policy }` where `policy` is a
// deep-frozen clone of the original configuration and never changes.
const entries = new Map();

// Recursively freeze every plain object and array reachable from `value`.
// Functions, RegExps and other non-plain values are left untouched and are
// safe to share between requests because sanitize-html treats them as
// immutable configuration.
function deepFreeze(value) {
  if (Array.isArray(value)) {
    value.forEach(deepFreeze);
    return Object.freeze(value);
  }
  if (isPlainObject(value)) {
    Object.keys(value).forEach(function(k) {
      deepFreeze(value[k]);
    });
    return Object.freeze(value);
  }
  return value;
}

// Structural deep clone of configuration. Plain objects and arrays are
// duplicated; functions and RegExps (e.g. transformTags callbacks, allowed
// class matchers) are shared by reference as they are immutable inputs.
// Symbol-keyed markers are carried over so a clone remembers its origin.
function clone(value) {
  if (Array.isArray(value)) {
    return value.map(clone);
  }
  if (isPlainObject(value)) {
    const copy = {};
    Object.keys(value).forEach(function(k) {
      copy[k] = clone(value[k]);
    });
    if (KEY in value) {
      Object.defineProperty(copy, KEY, {
        value: value[KEY],
        enumerable: false,
        configurable: true,
        writable: true
      });
    }
    return copy;
  }
  return value;
}

const functionIds = new Map();
let nextFunctionId = 1;
function functionId(fn) {
  let id = functionIds.get(fn);
  if (!id) {
    id = nextFunctionId++;
    functionIds.set(fn, id);
  }
  return id;
}

// Produce a stable identity token for a configuration object. Objects and
// arrays are traversed structurally so that two independently built but
// identical configurations share a cache entry; functions are identified by
// reference and RegExps by their source and flags. Symbol markers are not
// part of the fingerprint.
function fingerprint(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (typeof value === 'function') {
    return '[function ' + (value.name || 'anonymous') + '#' + functionId(value) + ']';
  }
  if (value instanceof RegExp) {
    return '[regexp ' + value.source + '/' + value.flags + ']';
  }
  if (Array.isArray(value)) {
    return '[' + value.map(fingerprint).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map(function(k) {
    return JSON.stringify(k) + ':' + fingerprint(value[k]);
  }).join(',') + '}';
}

function isEntry(value) {
  return Boolean(value) && typeof value === 'object' &&
    Object.prototype.hasOwnProperty.call(value, 'key') &&
    Object.prototype.hasOwnProperty.call(value, 'policy');
}

// Resolve any accepted argument (a cache entry, a released snapshot, or a raw
// initial configuration) to its stable, frozen cache entry.
function resolveEntry(options) {
  if (isEntry(options)) {
    return entries.get(options.key) || options;
  }
  if (options && typeof options === 'object' && KEY in options) {
    const entry = entries.get(options[KEY]);
    if (entry) {
      return entry;
    }
  }
  const key = fingerprint(options || {});
  let entry = entries.get(key);
  if (!entry) {
    const policyCopy = clone(options || {});
    Object.defineProperty(policyCopy, KEY, {
      value: key,
      enumerable: false,
      configurable: true,
      writable: true
    });
    entry = {
      key,
      policy: deepFreeze(policyCopy)
    };
    entries.set(key, entry);
  }
  return entry;
}

// Cache (and freeze) an initial configuration, returning the stable cache
// entry. Reusing the same initial configuration always returns the same
// entry. Callers obtain per-request copies through `release`.
function register(options) {
  return resolveEntry(options);
}

// Return a fresh, isolated and frozen snapshot built from the original
// configuration. Accepts a cache entry, a previously released snapshot (in
// which case its marked origin is used), or a raw initial-configuration
// object.
function release(options) {
  const entry = resolveEntry(options);
  const snapshot = clone(entry.policy);
  return deepFreeze(snapshot);
}

// Retry starts from the original configuration, never from the (possibly
// mutated or partially processed) snapshot of a previous attempt.
function retry(options) {
  return release(options);
}

function clear() {
  entries.clear();
  functionIds.clear();
  nextFunctionId = 1;
}

// Number of distinct initial configurations currently cached. Exposed for
// diagnostics and tests.
function size() {
  return entries.size;
}

module.exports = {
  clone,
  deepFreeze,
  fingerprint,
  register,
  release,
  retry,
  clear,
  size
};
