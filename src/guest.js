// The pretend browser a sample runs in. This text is evaluated INSIDE the QuickJS guest, never on the
// host: every object below lives in the guest's own heap. The only way out is `record`, which hands the
// host two strings.
export const GUEST_ENVIRONMENT = String.raw`
(function (record, instrument, settings) {
  var G = globalThis;
  // The sample shares these built-ins and may replace any of them, to break the recording or to lie to it.
  // What records an action therefore uses only the copies taken here, before the sample runs.
  // It also keeps its own tables, proxy handlers and records without a prototype (bare), so that a value,
  // trap or accessor planted on Object.prototype is never found on them.
  var Object = G.Object, String = G.String, Proxy = G.Proxy, Symbol = G.Symbol, Promise = G.Promise, Boolean = G.Boolean, Error = G.Error, WeakMap = G.WeakMap;
  var apply = G.Reflect.apply, stringify = G.JSON.stringify, setPrototypeOf = Object.setPrototypeOf, defineProperty = Object.defineProperty, create = Object.create;
  var hasOwn = Object.prototype.hasOwnProperty, resolve = Promise.resolve, toPrimitive = Symbol.toPrimitive;
  var weakGet = WeakMap.prototype.get, weakSet = WeakMap.prototype.set;
  function bare(object) { return setPrototypeOf(object, null); }
  var S = bare({ indexOf: String.prototype.indexOf, slice: String.prototype.slice, trim: String.prototype.trim, lower: String.prototype.toLowerCase, upper: String.prototype.toUpperCase });
  function own(object, key) { return apply(hasOwn, object, [key]); }
  // What every object has (constructor, hasOwnProperty and so on), as it was before the sample ran.
  var inherited = create(null);
  Object.getOwnPropertyNames(Object.prototype).forEach(function (name) {
    var property = Object.getOwnPropertyDescriptor(Object.prototype, name);
    if ('value' in property) inherited[name] = property.value;
  });
  function lookup(table, key) { return own(table, key) ? table[key] : own(inherited, key) ? inherited[key] : undefined; }
  // Defines a property outright; an assignment would run a setter planted on a prototype.
  function define(object, name, value) { defineProperty(object, name, { __proto__: null, value: value, writable: true, enumerable: true, configurable: true }); }
  // What a shim remembers about an object the sample holds, kept where the sample cannot reach it.
  var states = new WeakMap();
  function state(object) {
    var known = apply(weakGet, states, [object]);
    if (!known) apply(weakSet, states, [object, known = create(null)]);
    return known;
  }
  function contains(value, part) { return apply(S.indexOf, value, [part]) >= 0; }
  function resolved(value) { return apply(resolve, Promise, [value]); }
  function append(list, value) { define(list, list.length, value); }
  function includes(list, item) { for (var i = 0; i < list.length; i++) if (list[i] === item) return true; return false; }
  function isHandler(key) {
    if (typeof key !== 'string' || key.length < 3 || key[0] !== 'o' || key[1] !== 'n') return false;
    for (var i = 2; i < key.length; i++) if (key[i] < 'a' || key[i] > 'z') return false;
    return true;
  }
  var CONFIG = JSON.parse(settings); // chosen by the host: where the pretend visit came from
  var overrides = Object.create(null);
  CONFIG.variables.forEach(function (entry) { overrides[entry.name] = entry.value; });
  function override(name) { return own(overrides, name); }
  var MARK = bare({ cookie: '__JSD_COOKIE__', storage: '__JSD_STORAGE__', form: '__JSD_FORM__', clipboard: '__JSD_CLIPBOARD__', keys: '__JSD_KEY__' });
  var encoded = []; // Base64 of marked text, so a value is still recognised after btoa
  var tasks = [];
  var HIDDEN = bare({ process: 1, require: 1, module: 1, exports: 1, global: 1, Deno: 1, Bun: 1, WebAssembly: 1, importScripts: 1, __dirname: 1, __filename: 1 });

  function text(value) { try { return typeof value === 'string' ? value : value == null ? '' : String(value); } catch (e) { return ''; } }
  function sensitive() {
    var found = [];
    for (var i = 0; i < arguments.length; i++) {
      var value = text(arguments[i]);
      for (var kind in MARK) if (contains(value, MARK[kind]) && !includes(found, kind)) append(found, kind);
      for (var j = 0; j < encoded.length; j++) {
        if (!contains(value, encoded[j].text)) continue;
        var kinds = encoded[j].kinds;
        for (var k = 0; k < kinds.length; k++) if (!includes(found, kinds[k])) append(found, kinds[k]);
      }
    }
    return found;
  }
  function emit(kind, fields) {
    try {
      bare(fields);
      // Written out by hand, a string at a time: given an object, stringify itself uses lists and lookups
      // that a setter planted on Array.prototype can break.
      var json = '{"kind":' + stringify(kind);
      for (var name in fields) {
        var value = fields[name];
        if (typeof value === 'string') json += ',"' + name + '":' + stringify(value.length > 65536 ? apply(S.slice, value, [0, 65536]) : value);
      }
      var list = '', marks = fields.sensitive || [];
      for (var i = 0; i < marks.length; i++) list += (i ? ',' : '') + stringify(marks[i]);
      record(kind, json + ',"sensitive":[' + list + ']}');
    } catch (e) { lost = true; }
  }
  var lost = false; // an action could not be recorded, which the host is told
  var dropped = 0; // callbacks that did not fit the queue; the host reports the run as cut short
  var next = 0; // the first task that has not run
  function later(fn, argument) {
    if (typeof fn !== 'function') return;
    if (tasks.length - next < 400) append(tasks, { fn: fn, argument: argument }); else dropped++;
  }

  // Anything a script asks for that is not modelled: callable, constructible, endlessly chainable.
  // A stand-in for a name the page never defined carries that name, and says so when it is turned into
  // text, so a recorded URL shows "{unknown:host}" instead of silently losing the piece.
  function anything(dom, settled, label) {
    var target = function () {};
    var cache = create(null);
    var shown = label ? '{unknown:' + label + '}' : '';
    return new Proxy(target, bare({
      get: function (t, key) {
        if (typeof key === 'symbol') return key === toPrimitive ? function (hint) { return hint === 'number' ? NaN : shown; } : undefined;
        if (key === 'prototype') return undefined;
        // Thenable once: the callback receives a stand-in that is not itself thenable, so promises settle.
        if (key === 'then') return settled ? undefined : function (ok) { later(ok, anything(dom, true, label)); return anything(dom, false, label); };
        if (key === 'toString' || key === 'valueOf' || key === 'toJSON') return function () { return shown; };
        if (key === 'length') return 0;
        if (own(cache, key) || own(inherited, key)) return lookup(cache, key);
        if (dom && (key === 'value' || key === 'innerText' || key === 'textContent')) return MARK.form;
        if (dom && (key === 'key' || key === 'code')) return MARK.keys;
        if (key === 'clipboardData') return clipboardData;
        return (cache[key] = anything(dom, false, label && label.length < 80 ? label + '.' + key : label));
      },
      set: function (t, key, value) {
        cache[key] = value;
        if (typeof key !== 'string') return true;
        if (isHandler(key)) later(value, anything(true));
        else if (typeof value === 'string' && value) element(dom, key, value);
        return true;
      },
      has: function () { return true; },
      apply: function (t, self, args) {
        for (var i = 0; i < args.length; i++) later(args[i], anything(true));
        return anything(dom);
      },
      construct: function (t, args) {
        for (var i = 0; i < args.length; i++) later(args[i], anything(true));
        return anything(dom);
      }
    }));
  }
  function element(tag, key, value) {
    if (key === 'src') emit(tag === 'script' ? 'script' : tag === 'iframe' ? 'frame' : 'image', { url: value, sensitive: sensitive(value) });
    else if (key === 'innerHTML' || key === 'outerHTML' || key === 'srcdoc') { if (contains(value, '<')) emit('markup', { html: value }); }
    else if (key === 'href' && tag === 'location') emit('redirect', { url: value, sensitive: sensitive(value) });
  }
  function tagged(tag) {
    var inner = anything(true);
    return new Proxy(function () {}, bare({
      get: function (t, key) { return key === 'tagName' ? apply(S.upper, tag, []) : inner[key]; },
      set: function (t, key, value) {
        if (typeof key === 'string' && typeof value === 'string' && value && (key === 'src' || key === 'innerHTML' || key === 'outerHTML' || key === 'srcdoc')) element(tag, key, value);
        else inner[key] = value;
        return true;
      },
      has: function () { return true; }
    }));
  }

  var clipboardData = {
    getData: function () { return MARK.clipboard; },
    setData: function (type, value) { emit('clipboard-write', { body: text(value) }); }
  };
  var storage = function () {
    return new Proxy({}, bare({
      get: function (t, key) {
        if (key === 'getItem' || key === 'key') return function () { return MARK.storage; };
        if (key === 'setItem' || key === 'removeItem' || key === 'clear') return function () {};
        if (key === 'length') return 1;
        return typeof key === 'symbol' ? undefined : MARK.storage;
      },
      set: function () { return true; }
    }));
  };

  var place = { protocol: 'https:', host: 'shop.example.org', hostname: 'shop.example.org', port: '', origin: 'https://shop.example.org', pathname: '/checkout', search: '', hash: '' };
  var href = 'https://shop.example.org/checkout';
  var location = new Proxy({}, bare({
    get: function (t, key) {
      if (typeof key === 'string' && override('location.' + key)) return overrides['location.' + key];
      if (key === 'href') return href;
      if (key === 'toString' || key === toPrimitive) return function () { return override('location.href') ? overrides['location.href'] : href; };
      if (key === 'assign' || key === 'replace') return function (url) { emit('redirect', { url: text(url), sensitive: sensitive(url) }); };
      if (key === 'reload') return function () {};
      return typeof key === 'symbol' ? undefined : lookup(place, key);
    },
    set: function (t, key, value) { if (key === 'href') emit('redirect', { url: text(value), sensitive: sensitive(value) }); return true; }
  }));
  function defineLocation(object) {
    defineProperty(object, 'location', {
      configurable: true,
      get: function () { return location; },
      set: function (value) { emit('redirect', { url: text(value), sensitive: sensitive(value) }); }
    });
  }

  var documentBase = anything(true);
  var document = new Proxy(function () {}, bare({
    get: function (t, key) {
      if (typeof key === 'string' && override('document.' + key)) return overrides['document.' + key];
      if (key === 'cookie') return 'session=' + MARK.cookie;
      if (key === 'write' || key === 'writeln') return function () {
        var html = '';
        for (var i = 0; i < arguments.length; i++) html += text(arguments[i]);
        emit('document.write', { html: html });
      };
      if (key === 'createElement') return function (tag) { return tagged(apply(S.lower, text(tag), [])); };
      if (key === 'location') return location;
      // Injected loaders often act only for visitors arriving from elsewhere, so the visit has a referrer.
      // Some branch on which site that was, so the host can choose it, or choose none.
      if (key === 'referrer') return CONFIG.referrer;
      if (key === 'domain') return place.hostname;
      if (key === 'URL' || key === 'documentURI') return href;
      if (key === 'readyState') return 'complete';
      if (key === 'getSelection') return function () { return ''; };
      return documentBase[key];
    },
    set: function (t, key, value) {
      if (key === 'location') emit('redirect', { url: text(value), sensitive: sensitive(value) });
      else if (key !== 'cookie') documentBase[key] = value;
      return true;
    },
    has: function () { return true; }
  }));

  var navigatorBase = anything(false);
  var navigator = new Proxy({}, bare({
    get: function (t, key) {
      if (typeof key === 'string' && override('navigator.' + key)) return overrides['navigator.' + key];
      var known = {
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
        platform: 'Win32', language: 'en-US', languages: ['en-US', 'en'], vendor: 'Google Inc.', webdriver: false,
        hardwareConcurrency: 8, deviceMemory: 8, maxTouchPoints: 0, cookieEnabled: true, onLine: true
      };
      if (own(known, key) || own(inherited, key)) return lookup(known, key);
      if (key === 'sendBeacon') return function (url, body) { emit('beacon', { url: text(url), method: 'POST', body: text(body), sensitive: sensitive(url, body) }); return true; };
      if (key === 'clipboard') return {
        readText: function () { return resolved(MARK.clipboard); },
        read: function () { return resolved(MARK.clipboard); },
        writeText: function (value) { emit('clipboard-write', { body: text(value) }); return resolved(); }
      };
      return typeof key === 'symbol' ? undefined : navigatorBase[key];
    }
  }));

  function XMLHttpRequest() { define(this, 'readyState', 0); define(this, 'status', 200); define(this, 'responseText', ''); define(this, 'response', ''); }
  XMLHttpRequest.prototype.open = function (method, url) { var request = state(this); request.method = text(method); request.url = text(url); };
  XMLHttpRequest.prototype.setRequestHeader = function () {};
  XMLHttpRequest.prototype.addEventListener = function (type, fn) { later(fn, anything(true)); };
  XMLHttpRequest.prototype.send = function (body) {
    var request = state(this);
    emit('xhr', { url: request.url, method: request.method, body: text(body), sensitive: sensitive(request.url, body) });
    try { define(this, 'readyState', 4); } catch (e) {} // the sample may have frozen it
    var self = this;
    function notify(handler) { if (typeof handler === 'function') later(function (event) { apply(handler, self, [event]); }, anything(true)); }
    notify(self.onload); notify(self.onreadystatechange); notify(self.onloadend);
  };
  function WebSocket(url) {
    var address = state(this).url = text(url);
    define(this, 'url', address); define(this, 'readyState', 1);
    emit('websocket', { url: address, sensitive: sensitive(url) });
    var self = this;
    later(function () {
      if (typeof self.onopen === 'function') self.onopen({});
      if (typeof self.onmessage === 'function') self.onmessage({ data: '' });
    });
  }
  WebSocket.prototype.send = function (body) { emit('websocket-send', { url: state(this).url, body: text(body), sensitive: sensitive(body) }); };
  WebSocket.prototype.close = function () {};
  WebSocket.prototype.addEventListener = function (type, fn) { later(fn, type === 'message' ? { data: '' } : {}); };
  function Worker(url) { emit('worker', { url: text(url), sensitive: [] }); return anything(false); }

  var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  // Tables, because payloads are long and a call per character is slow: a digit to its value, a byte to its
  // character and back.
  var digits = create(null), characters = create(null), bytes = create(null);
  for (var digit = 0; digit < 64; digit++) digits[alphabet[digit]] = digit;
  for (var byte = 0; byte < 256; byte++) bytes[characters[byte] = String.fromCharCode(byte)] = byte;
  function btoa(input) {
    var value = text(input), length = value.length, out = '';
    for (var i = 0; i < length; i += 3) {
      var a = bytes[value[i]], b = i + 1 < length ? bytes[value[i + 1]] : 0, c = i + 2 < length ? bytes[value[i + 2]] : 0;
      if (a === undefined || b === undefined || c === undefined) throw new Error('InvalidCharacterError');
      var bits = (a << 16) | (b << 8) | c;
      out += alphabet[(bits >> 18) & 63] + alphabet[(bits >> 12) & 63] + (i + 1 < length ? alphabet[(bits >> 6) & 63] : '=') + (i + 2 < length ? alphabet[bits & 63] : '=');
    }
    var kinds = sensitive(value);
    if (kinds.length && out.length >= 8 && encoded.length < 200) {
      var end = out.length;
      while (out[end - 1] === '=') end--;
      append(encoded, { text: apply(S.slice, out, [0, end - 1]), kinds: kinds });
    }
    return out;
  }
  function atob(input) {
    var value = text(input), length = value.length, out = '', bits = 0, count = 0, padded = false;
    for (var i = 0; i < length; i++) {
      var character = value[i], index = digits[character];
      if (index === undefined) {
        if (character === '=') { padded = true; continue; }
        if (character === ' ' || character === '\n' || character === '\r' || character === '\t' || character === '\f') continue;
      }
      if (index === undefined || padded) throw new Error('InvalidCharacterError');
      bits = (bits << 6) | index; count += 6;
      if (count >= 8) { count -= 8; out += characters[(bits >> count) & 255]; }
    }
    return out;
  }

  // Code built from strings is recorded, then run here in the guest so that the next layer shows itself.
  // The global eval stays the native one: a direct eval(...) must keep seeing the caller's local variables.
  // The host rewrites each direct call to eval(__jsd_e(...)), which records the text and passes it on, and
  // every other mention of eval to __jsd_ie, the recording indirect eval below. Both names end in letters
  // chosen for the run, so that a sample cannot be written to shadow them, and neither can be replaced.
  var realEval = G.eval, RealFunction = G.Function;
  function prepared(code) { try { var out = instrument(code); return typeof out === 'string' ? out : code; } catch (e) { return code; } }
  function passThrough(code) {
    if (code === realEval) return recordedEval;
    if (typeof code !== 'string') return code;
    if (apply(S.trim, code, [])) emit('eval', { code: code });
    return prepared(code);
  }
  function recordedEval(code) {
    if (typeof code !== 'string') return code;
    if (apply(S.trim, code, [])) emit('eval', { code: code });
    return realEval(prepared(code));
  }
  function RecordedFunction() {
    var args = [];
    for (var i = 0; i < arguments.length; i++) append(args, arguments[i]);
    var body = args.length ? text(args[args.length - 1]) : '';
    if (apply(S.trim, body, [])) emit('Function', { code: body });
    if (args.length) args[args.length - 1] = prepared(body);
    return apply(RealFunction, this, args);
  }
  RecordedFunction.prototype = RealFunction.prototype;
  RealFunction.prototype.constructor = RecordedFunction;
  function timer(kind) {
    return function (work) {
      if (typeof work === 'string') {
        if (apply(S.trim, work, [])) emit('timer', { code: work });
        later(function () { realEval(prepared(work)); });
      } else later(work);
      return tasks.length - next;
    };
  }

  // window, self and globalThis are a view of the global object whose eval is the recording one, and
  // which answers undefined for names nothing defined, as a real window does.
  var objectTop = Object.getPrototypeOf(G);
  var view = new Proxy(G, bare({
    get: function (t, key) {
      if (key === 'eval') return recordedEval;
      if (key === 'window' || key === 'self' || key === 'globalThis' || key === 'top' || key === 'parent' || key === 'frames') return view;
      if (own(t, key)) return t[key];
      return objectTop && key in objectTop ? objectTop[key] : undefined;
    },
    set: function (t, key, value) {
      t[key] = value;
      // window.onfoo = handler: the page would call it, so it gets a turn (the names below queue themselves).
      if (isHandler(key) && !own(handlers, key)) later(value, anything(true));
      return true;
    },
    has: function (t, key) { return own(t, key) || Boolean(objectTop && key in objectTop); },
    deleteProperty: function (t, key) { return delete t[key]; }
  }));

  var globals = {
    window: view, self: view, top: view, parent: view, frames: view, globalThis: view,
    document: document, navigator: navigator,
    localStorage: storage(), sessionStorage: storage(), XMLHttpRequest: XMLHttpRequest, WebSocket: WebSocket, Worker: Worker,
    Image: function () { return tagged('img'); }, atob: atob, btoa: btoa, Function: RecordedFunction,
    setTimeout: timer('timeout'), setInterval: timer('interval'), setImmediate: timer('immediate'),
    requestAnimationFrame: timer('frame'), requestIdleCallback: timer('idle'), queueMicrotask: timer('microtask'),
    clearTimeout: function () {}, clearInterval: function () {}, cancelAnimationFrame: function () {},
    fetch: function (url, options) {
      options = options || bare({});
      emit('fetch', { url: text(url), method: text(options.method || 'GET'), body: text(options.body), sensitive: sensitive(url, options.body) });
      return resolved(anything(false));
    },
    addEventListener: function (type, fn) { later(fn, anything(true)); }, removeEventListener: function () {}, dispatchEvent: function () { return true; },
    innerWidth: 1280, innerHeight: 720, outerWidth: 1280, outerHeight: 800, devicePixelRatio: 1, name: '', origin: place.origin,
    screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 },
    alert: function () {}, confirm: function () { return true; }, prompt: function () { return ''; }, open: function (url) { if (url) emit('redirect', { url: text(url), sensitive: sensitive(url) }); return anything(false); }
  };
  for (var name in globals) {
    try { Object.defineProperty(G, name, { value: globals[name], writable: true, configurable: true, enumerable: false }); } catch (e) {}
  }
  defineProperty(G, CONFIG.names.direct, { value: passThrough });
  defineProperty(G, CONFIG.names.indirect, { value: recordedEval });
  // Only in a run made because an earlier one ran out of stack; see emulate. Fails with the same error
  // unless there is stack enough left for an action to be recorded.
  function descend(depth) { return depth ? descend(depth - 1) + 1 : stringify('room').length; }
  if (CONFIG.names.room) defineProperty(G, CONFIG.names.room, { value: function () { descend(24); } });
  defineLocation(G);
  // Add ordinary global variables and properties to the pretend environment only.
  CONFIG.variables.forEach(function (entry) {
    var parts = entry.name.split('.');
    if (['location', 'document', 'navigator'].indexOf(parts[0]) !== -1) return;
    var target = G;
    for (var i = 0; i < parts.length - 1; i++) {
      if (target[parts[i]] == null) target[parts[i]] = {};
      target = target[parts[i]];
      if (typeof target !== 'object' && typeof target !== 'function') throw new Error('Cannot set variable ' + entry.name);
    }
    target[parts[parts.length - 1]] = entry.value;
    if (target[parts[parts.length - 1]] !== entry.value) throw new Error('Cannot set variable ' + entry.name);
  });
  // A bare "onload = handler" assigns to the global object itself, so these are properties that queue what they are given.
  var handlers = create(null);
  ['onload', 'onerror', 'onmessage', 'onclick', 'onkeydown', 'onkeyup', 'onkeypress', 'onsubmit', 'onfocus', 'onblur', 'onscroll',
    'onmousemove', 'onbeforeunload', 'onunload', 'onpageshow', 'onpagehide', 'onhashchange', 'onpopstate', 'oncopy', 'onpaste'].forEach(function (name) {
    handlers[name] = null;
    try {
      Object.defineProperty(G, name, {
        configurable: true, enumerable: false,
        get: function () { return handlers[name]; },
        set: function (value) { handlers[name] = value; later(value, anything(true)); }
      });
    } catch (e) {}
  });

  // Names nothing defines (a library the page would have loaded) resolve to an inert stand-in instead of
  // stopping the script. Names that would only exist outside a browser stay undefined.
  var fallback = create(null);
  try {
    setPrototypeOf(G, new Proxy(objectTop || {}, bare({
      has: function (t, key) { return typeof key === 'string' && !HIDDEN[key]; },
      get: function (t, key) {
        if (key in t) return t[key];
        if (typeof key !== 'string' || HIDDEN[key] || key === 'undefined') return undefined;
        return fallback[key] || (fallback[key] = anything(false, false, key));
      }
    })));
  } catch (e) {}

  // Run queued callbacks: timers, listeners, handlers. Returns how many are still waiting,
  // or, once an action was lost, that number n as -1 - n.
  return function drain(limit) {
    var ran = 0;
    while (next < tasks.length && ran < limit) {
      var task = tasks[next]; ran++;
      tasks[next++] = undefined;
      try { apply(task.fn, view, [task.argument]); } catch (e) {}
    }
    var waiting = tasks.length - next + dropped;
    return lost ? -1 - waiting : waiting;
  };
})
`;
