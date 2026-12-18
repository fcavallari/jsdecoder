// The pretend browser a sample runs in. This text is evaluated INSIDE the QuickJS guest, never on the
// host: every object below lives in the guest's own heap. The only way out is `record`, which hands the
// host two strings.
export const GUEST_ENVIRONMENT = String.raw`
(function (record, instrument, settings) {
  var G = globalThis;
  var CONFIG = JSON.parse(settings); // chosen by the host: where the pretend visit came from
  var overrides = Object.create(null);
  CONFIG.variables.forEach(function (entry) { overrides[entry.name] = entry.value; });
  function override(name) { return Object.prototype.hasOwnProperty.call(overrides, name); }
  var MARK = { cookie: '__JSD_COOKIE__', storage: '__JSD_STORAGE__', form: '__JSD_FORM__', clipboard: '__JSD_CLIPBOARD__', keys: '__JSD_KEY__' };
  var encoded = []; // Base64 of marked text, so a value is still recognised after btoa
  var tasks = [];
  var HIDDEN = { process: 1, require: 1, module: 1, exports: 1, global: 1, Deno: 1, Bun: 1, WebAssembly: 1, importScripts: 1, __dirname: 1, __filename: 1 };

  function text(value) { try { return typeof value === 'string' ? value : value == null ? '' : String(value); } catch (e) { return ''; } }
  function sensitive() {
    var found = [];
    for (var i = 0; i < arguments.length; i++) {
      var value = text(arguments[i]);
      for (var kind in MARK) if (value.indexOf(MARK[kind]) >= 0 && found.indexOf(kind) < 0) found.push(kind);
      for (var j = 0; j < encoded.length; j++) {
        if (value.indexOf(encoded[j].text) >= 0) encoded[j].kinds.forEach(function (kind) { if (found.indexOf(kind) < 0) found.push(kind); });
      }
    }
    return found;
  }
  function emit(kind, fields) {
    fields.kind = kind;
    for (var name in fields) if (typeof fields[name] === 'string' && fields[name].length > 65536) fields[name] = fields[name].slice(0, 65536);
    try { record(kind, JSON.stringify(fields)); } catch (e) {}
  }
  var dropped = 0; // callbacks that did not fit the queue; the host reports the run as cut short
  function later(fn, argument) {
    if (typeof fn !== 'function') return;
    if (tasks.length < 400) tasks.push([fn, argument]); else dropped++;
  }

  // Anything a script asks for that is not modelled: callable, constructible, endlessly chainable.
  // A stand-in for a name the page never defined carries that name, and says so when it is turned into
  // text, so a recorded URL shows "{unknown:host}" instead of silently losing the piece.
  function anything(dom, settled, label) {
    var target = function () {};
    var cache = {};
    var shown = label ? '{unknown:' + label + '}' : '';
    return new Proxy(target, {
      get: function (t, key) {
        if (typeof key === 'symbol') return key === Symbol.toPrimitive ? function (hint) { return hint === 'number' ? NaN : shown; } : undefined;
        if (key === 'prototype') return undefined;
        // Thenable once: the callback receives a stand-in that is not itself thenable, so promises settle.
        if (key === 'then') return settled ? undefined : function (ok) { later(ok, anything(dom, true, label)); return anything(dom, false, label); };
        if (key === 'toString' || key === 'valueOf' || key === 'toJSON') return function () { return shown; };
        if (key === 'length') return 0;
        if (key in cache) return cache[key];
        if (dom && (key === 'value' || key === 'innerText' || key === 'textContent')) return MARK.form;
        if (dom && (key === 'key' || key === 'code')) return MARK.keys;
        if (key === 'clipboardData') return clipboardData;
        return (cache[key] = anything(dom, false, label && label.length < 80 ? label + '.' + key : label));
      },
      set: function (t, key, value) {
        cache[key] = value;
        if (typeof key !== 'string') return true;
        if (/^on[a-z]+$/.test(key)) later(value, anything(true));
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
    });
  }
  function element(tag, key, value) {
    if (key === 'src') emit(tag === 'script' ? 'script' : tag === 'iframe' ? 'frame' : 'image', { url: value, sensitive: sensitive(value) });
    else if (key === 'innerHTML' || key === 'outerHTML' || key === 'srcdoc') { if (value.indexOf('<') >= 0) emit('markup', { html: value }); }
    else if (key === 'href' && tag === 'location') emit('redirect', { url: value, sensitive: sensitive(value) });
  }
  function tagged(tag) {
    var inner = anything(true);
    return new Proxy(function () {}, {
      get: function (t, key) { return key === 'tagName' ? String(tag).toUpperCase() : inner[key]; },
      set: function (t, key, value) {
        if (typeof key === 'string' && typeof value === 'string' && value && (key === 'src' || key === 'innerHTML' || key === 'outerHTML' || key === 'srcdoc')) element(tag, key, value);
        else inner[key] = value;
        return true;
      },
      has: function () { return true; }
    });
  }

  var clipboardData = {
    getData: function () { return MARK.clipboard; },
    setData: function (type, value) { emit('clipboard-write', { body: text(value) }); }
  };
  var storage = function () {
    return new Proxy({}, {
      get: function (t, key) {
        if (key === 'getItem' || key === 'key') return function () { return MARK.storage; };
        if (key === 'setItem' || key === 'removeItem' || key === 'clear') return function () {};
        if (key === 'length') return 1;
        return typeof key === 'symbol' ? undefined : MARK.storage;
      },
      set: function () { return true; }
    });
  };

  var place = { protocol: 'https:', host: 'shop.example.org', hostname: 'shop.example.org', port: '', origin: 'https://shop.example.org', pathname: '/checkout', search: '', hash: '' };
  var href = 'https://shop.example.org/checkout';
  var location = new Proxy({}, {
    get: function (t, key) {
      if (typeof key === 'string' && override('location.' + key)) return overrides['location.' + key];
      if (key === 'href') return href;
      if (key === 'toString' || key === Symbol.toPrimitive) return function () { return override('location.href') ? overrides['location.href'] : href; };
      if (key === 'assign' || key === 'replace') return function (url) { emit('redirect', { url: text(url), sensitive: sensitive(url) }); };
      if (key === 'reload') return function () {};
      return typeof key === 'symbol' ? undefined : place[key];
    },
    set: function (t, key, value) { if (key === 'href') emit('redirect', { url: text(value), sensitive: sensitive(value) }); return true; }
  });
  function defineLocation(object) {
    Object.defineProperty(object, 'location', {
      configurable: true,
      get: function () { return location; },
      set: function (value) { emit('redirect', { url: text(value), sensitive: sensitive(value) }); }
    });
  }

  var documentBase = anything(true);
  var document = new Proxy(function () {}, {
    get: function (t, key) {
      if (typeof key === 'string' && override('document.' + key)) return overrides['document.' + key];
      if (key === 'cookie') return 'session=' + MARK.cookie;
      if (key === 'write' || key === 'writeln') return function () { emit('document.write', { html: Array.prototype.map.call(arguments, text).join('') }); };
      if (key === 'createElement') return function (tag) { return tagged(text(tag).toLowerCase()); };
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
  });

  var navigatorBase = anything(false);
  var navigator = new Proxy({}, {
    get: function (t, key) {
      if (typeof key === 'string' && override('navigator.' + key)) return overrides['navigator.' + key];
      var known = {
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
        platform: 'Win32', language: 'en-US', languages: ['en-US', 'en'], vendor: 'Google Inc.', webdriver: false,
        hardwareConcurrency: 8, deviceMemory: 8, maxTouchPoints: 0, cookieEnabled: true, onLine: true
      };
      if (key in known) return known[key];
      if (key === 'sendBeacon') return function (url, body) { emit('beacon', { url: text(url), method: 'POST', body: text(body), sensitive: sensitive(url, body) }); return true; };
      if (key === 'clipboard') return {
        readText: function () { return Promise.resolve(MARK.clipboard); },
        read: function () { return Promise.resolve(MARK.clipboard); },
        writeText: function (value) { emit('clipboard-write', { body: text(value) }); return Promise.resolve(); }
      };
      return typeof key === 'symbol' ? undefined : navigatorBase[key];
    }
  });

  function XMLHttpRequest() { this.readyState = 0; this.status = 200; this.responseText = ''; this.response = ''; }
  XMLHttpRequest.prototype.open = function (method, url) { this._method = text(method); this._url = text(url); };
  XMLHttpRequest.prototype.setRequestHeader = function () {};
  XMLHttpRequest.prototype.addEventListener = function (type, fn) { later(fn, anything(true)); };
  XMLHttpRequest.prototype.send = function (body) {
    emit('xhr', { url: this._url, method: this._method, body: text(body), sensitive: sensitive(this._url, body) });
    this.readyState = 4;
    var self = this;
    ['onload', 'onreadystatechange', 'onloadend'].forEach(function (name) { if (typeof self[name] === 'function') later(self[name].bind(self), anything(true)); });
  };
  function WebSocket(url) {
    this.url = text(url); this.readyState = 1;
    emit('websocket', { url: this.url, sensitive: sensitive(url) });
    var self = this;
    later(function () {
      if (typeof self.onopen === 'function') self.onopen({});
      if (typeof self.onmessage === 'function') self.onmessage({ data: '' });
    });
  }
  WebSocket.prototype.send = function (body) { emit('websocket-send', { url: this.url, body: text(body), sensitive: sensitive(body) }); };
  WebSocket.prototype.close = function () {};
  WebSocket.prototype.addEventListener = function (type, fn) { later(fn, type === 'message' ? { data: '' } : {}); };
  function Worker(url) { emit('worker', { url: text(url), sensitive: [] }); return anything(false); }

  var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function btoa(input) {
    var value = text(input), out = '';
    for (var i = 0; i < value.length; i += 3) {
      var a = value.charCodeAt(i), b = value.charCodeAt(i + 1), c = value.charCodeAt(i + 2);
      if (a > 255 || b > 255 || c > 255) throw new Error('InvalidCharacterError');
      var bits = (a << 16) | ((b || 0) << 8) | (c || 0);
      out += alphabet[(bits >> 18) & 63] + alphabet[(bits >> 12) & 63] + (isNaN(b) ? '=' : alphabet[(bits >> 6) & 63]) + (isNaN(c) ? '=' : alphabet[bits & 63]);
    }
    var kinds = sensitive(value);
    if (kinds.length && out.length >= 8 && encoded.length < 200) encoded.push({ text: out.replace(/=+$/, '').slice(0, -1), kinds: kinds });
    return out;
  }
  function atob(input) {
    var value = text(input).replace(/[\t\n\f\r ]/g, '').replace(/=+$/, ''), out = '', bits = 0, count = 0;
    for (var i = 0; i < value.length; i++) {
      var index = alphabet.indexOf(value[i]);
      if (index < 0) throw new Error('InvalidCharacterError');
      bits = (bits << 6) | index; count += 6;
      if (count >= 8) { count -= 8; out += String.fromCharCode((bits >> count) & 255); }
    }
    return out;
  }

  // Code built from strings is recorded, then run here in the guest so that the next layer shows itself.
  // The global eval stays the native one: a direct eval(...) must keep seeing the caller's local variables.
  // The host rewrites each direct call to eval(__jsd_e(...)), which records the text and passes it on, and
  // every other mention of eval to __jsd_ie, the recording indirect eval below.
  var realEval = G.eval, RealFunction = G.Function;
  function prepared(code) { try { var out = instrument(code); return typeof out === 'string' ? out : code; } catch (e) { return code; } }
  function passThrough(code) {
    if (typeof code !== 'string') return code;
    if (code.trim()) emit('eval', { code: code });
    return prepared(code);
  }
  function recordedEval(code) {
    if (typeof code !== 'string') return code;
    if (code.trim()) emit('eval', { code: code });
    return realEval(prepared(code));
  }
  function RecordedFunction() {
    var args = Array.prototype.slice.call(arguments);
    var body = args.length ? text(args[args.length - 1]) : '';
    if (body.trim()) emit('Function', { code: body });
    if (args.length) args[args.length - 1] = prepared(body);
    return RealFunction.apply(this, args);
  }
  RecordedFunction.prototype = RealFunction.prototype;
  RealFunction.prototype.constructor = RecordedFunction;
  function timer(kind) {
    return function (work) {
      if (typeof work === 'string') {
        if (work.trim()) emit('timer', { code: work });
        later(function () { realEval(prepared(work)); });
      } else later(work);
      return tasks.length;
    };
  }

  // window, self and globalThis are a view of the global object whose eval is the recording one, and
  // which answers undefined for names nothing defined, as a real window does.
  var objectTop = Object.getPrototypeOf(G);
  var view = new Proxy(G, {
    get: function (t, key) {
      if (key === 'eval') return recordedEval;
      if (key === 'window' || key === 'self' || key === 'globalThis' || key === 'top' || key === 'parent' || key === 'frames') return view;
      if (Object.prototype.hasOwnProperty.call(t, key)) return t[key];
      return objectTop && key in objectTop ? objectTop[key] : undefined;
    },
    set: function (t, key, value) {
      t[key] = value;
      // window.onfoo = handler: the page would call it, so it gets a turn (the names below queue themselves).
      if (typeof key === 'string' && /^on[a-z]+$/.test(key) && !handlers.hasOwnProperty(key)) later(value, anything(true));
      return true;
    },
    has: function (t, key) { return Object.prototype.hasOwnProperty.call(t, key) || Boolean(objectTop && key in objectTop); },
    deleteProperty: function (t, key) { return delete t[key]; }
  });

  var globals = {
    window: view, self: view, top: view, parent: view, frames: view, globalThis: view, __jsd_e: passThrough, __jsd_ie: recordedEval,
    document: document, navigator: navigator,
    localStorage: storage(), sessionStorage: storage(), XMLHttpRequest: XMLHttpRequest, WebSocket: WebSocket, Worker: Worker,
    Image: function () { return tagged('img'); }, atob: atob, btoa: btoa, Function: RecordedFunction,
    setTimeout: timer('timeout'), setInterval: timer('interval'), setImmediate: timer('immediate'),
    requestAnimationFrame: timer('frame'), requestIdleCallback: timer('idle'), queueMicrotask: timer('microtask'),
    clearTimeout: function () {}, clearInterval: function () {}, cancelAnimationFrame: function () {},
    fetch: function (url, options) {
      options = options || {};
      emit('fetch', { url: text(url && url.url || url), method: text(options.method || 'GET'), body: text(options.body), sensitive: sensitive(url, options.body) });
      return Promise.resolve(anything(false));
    },
    addEventListener: function (type, fn) { later(fn, anything(true)); }, removeEventListener: function () {}, dispatchEvent: function () { return true; },
    innerWidth: 1280, innerHeight: 720, outerWidth: 1280, outerHeight: 800, devicePixelRatio: 1, name: '', origin: place.origin,
    screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 },
    alert: function () {}, confirm: function () { return true; }, prompt: function () { return ''; }, open: function (url) { if (url) emit('redirect', { url: text(url), sensitive: sensitive(url) }); return anything(false); }
  };
  for (var name in globals) {
    try { Object.defineProperty(G, name, { value: globals[name], writable: true, configurable: true, enumerable: false }); } catch (e) {}
  }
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
  var handlers = {};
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
  var fallback = {};
  try {
    Object.setPrototypeOf(G, new Proxy(objectTop || {}, {
      has: function (t, key) { return typeof key === 'string' && !HIDDEN[key]; },
      get: function (t, key) {
        if (key in t) return t[key];
        if (typeof key !== 'string' || HIDDEN[key] || key === 'undefined') return undefined;
        return fallback[key] || (fallback[key] = anything(false, false, key));
      }
    }));
  } catch (e) {}

  // Run queued callbacks: timers, listeners, handlers. Returns how many are still waiting.
  return function drain(limit) {
    var ran = 0;
    while (tasks.length && ran < limit) {
      var task = tasks.shift(); ran++;
      try { task[0](task[1]); } catch (e) {}
    }
    return tasks.length + dropped;
  };
})
`;
