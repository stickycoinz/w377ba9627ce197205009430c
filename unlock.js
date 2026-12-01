(() => {
  const form = document.getElementById('gate');
  const input = document.getElementById('pw');
  const btn = document.getElementById('go');
  const msg = document.getElementById('msg');
  const bar = document.getElementById('bar');
  const frame = document.getElementById('app');

  const MIME = {
    html: 'text/html; charset=utf-8',
    css: 'text/css; charset=utf-8',
    js: 'text/javascript; charset=utf-8',
    json: 'application/json',
    woff2: 'font/woff2',
    woff: 'font/woff',
    ttf: 'font/ttf',
    webp: 'image/webp',
    png: 'image/png',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    svg: 'image/svg+xml',
    txt: 'text/plain; charset=utf-8',
    yml: 'text/yaml',
    yaml: 'text/yaml',
    toml: 'text/plain',
    md: 'text/plain; charset=utf-8',
    mp3: 'audio/mpeg',
    wav: 'audio/wav',
    ogg: 'audio/ogg',
    m4a: 'audio/mp4',
    webm: 'audio/webm'
  };

  function mimeFor(path) {
    const ext = (path.split('.').pop() || '').toLowerCase();
    return MIME[ext] || 'application/octet-stream';
  }

  function status(text, ok) {
    msg.textContent = text;
    msg.className = ok ? 'ok' : '';
  }

  function dropOldServiceWorker() {
    try {
      if (navigator.serviceWorker) {
        navigator.serviceWorker.getRegistrations().then((regs) => {
          regs.forEach((r) => r.unregister());
        }).catch(() => {});
      }
      if (window.caches) {
        caches.keys().then((keys) => keys.forEach((k) => caches.delete(k))).catch(() => {});
      }
    } catch (e) {}
  }
  dropOldServiceWorker();

  async function deriveKey(password, salt, iterations) {
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
  }

  function u32(buf, off) {
    const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    return v.getUint32(off, false);
  }

  async function gunzip(bytes) {
    const cs = new DecompressionStream('gzip');
    const stream = new Blob([bytes]).stream().pipeThrough(cs);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  function parseArchive(bytes) {
    if (bytes.length < 8) throw new Error('short');
    const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
    if (magic !== 'SITE') throw new Error('bad magic');
    const headerLen = u32(bytes, 4);
    const headerStart = 8;
    const headerEnd = headerStart + headerLen;
    const header = JSON.parse(new TextDecoder().decode(bytes.subarray(headerStart, headerEnd)));
    const data = bytes.subarray(headerEnd);
    return header.map((f) => ({ path: f.p, bytes: data.subarray(f.o, f.o + f.n) }));
  }

  async function fetchBlob(url, onProg) {
    const res = await fetch(url, { cache: 'no-store' });
    if (!res.ok) throw new Error('fetch ' + res.status);
    const total = Number(res.headers.get('content-length') || 0);
    if (!res.body || !total) {
      const buf = new Uint8Array(await res.arrayBuffer());
      onProg(1);
      return buf;
    }
    const reader = res.body.getReader();
    const chunks = [];
    let received = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      received += value.length;
      onProg(received / total);
    }
    const out = new Uint8Array(received);
    let o = 0;
    for (const c of chunks) { out.set(c, o); o += c.length; }
    return out;
  }

  function stripQuery(p) {
    return String(p || '').trim().split('?')[0].split('#')[0];
  }

  function resolvePath(ref, fromFile) {
    const clean = stripQuery(ref);
    if (!clean || /^(https?:|data:|blob:|mailto:|javascript:|tel:)/i.test(clean) || clean.startsWith('#')) {
      return null;
    }
    const baseDir = fromFile.includes('/') ? fromFile.slice(0, fromFile.lastIndexOf('/') + 1) : '';
    try {
      return new URL(clean, 'https://preview.local/' + baseDir).pathname.replace(/^\//, '');
    } catch (e) {
      return clean.replace(/^\.\//, '');
    }
  }

  function rewriteCss(text, fromFile, map) {
    return text.replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, url) => {
      const path = resolvePath(url, fromFile);
      if (path && map[path]) return 'url("' + map[path] + '")';
      return m;
    });
  }

  function rewriteHtml(text, fromFile, map) {
    return text.replace(/\b(src|href)=(['"])([^'"]+)\2/gi, (m, attr, q, url) => {
      const path = resolvePath(url, fromFile || 'index.html');
      if (path && map[path]) return attr + '=' + q + map[path] + q;
      return m;
    });
  }

  // Hook injected into each packed HTML page. innerHTML/parser-created
  // <img src="…"> bypasses a patched HTMLImageElement.src setter, so
  // relative scan URLs were resolving against the blob: base and 404ing.
  // MutationObserver + setAttribute/innerHTML hooks rewrite those to blob URLs.
  function hookImpl() {
    var map = window.__PAE_MAP || {};
    function lookup(u) {
      if (!u) return null;
      var s = String(u);
      if (/^(blob:|data:|mailto:|javascript:|tel:)/i.test(s)) return null;
      var path = s.split('?')[0].split('#')[0];
      if (path.indexOf('./') === 0) path = path.slice(2);
      if (path.charAt(0) === '/') path = path.slice(1);
      if (map[path]) return map[path];
      try {
        if (/^https?:/i.test(s)) {
          path = new URL(s).pathname.replace(/^\//, '');
          if (map[path]) return map[path];
        }
      } catch (e) {}
      var keys = Object.keys(map);
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        if (s === k || path === k) return map[k];
        if (s.endsWith('/' + k) || path.endsWith('/' + k) || s.endsWith(k) || path.endsWith(k)) return map[k];
      }
      return null;
    }
    function hashOf(v) {
      var s = String(v);
      var i = s.indexOf('#');
      return i >= 0 ? s.slice(i) : '';
    }
    function rewriteSrcset(v) {
      return String(v).split(',').map(function (part) {
        var bits = part.trim().split(/\s+/);
        var b = lookup(bits[0]);
        if (b) bits[0] = b;
        return bits.join(' ');
      }).join(', ');
    }
    var _fetch = window.fetch;
    window.fetch = function (input, init) {
      var u = typeof input === 'string' ? input : (input && input.url);
      var b = lookup(u);
      if (b) {
        if (typeof input === 'string') return _fetch(b, init);
        try { return _fetch(new Request(b, input), init); } catch (e) { return _fetch(b, init); }
      }
      return _fetch.apply(this, arguments);
    };
    var _open = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      var b = lookup(url);
      return _open.call(this, method, b || url, arguments[2], arguments[3], arguments[4]);
    };
    function patchSrc(proto) {
      var desc = Object.getOwnPropertyDescriptor(proto, 'src');
      if (desc && desc.set) {
        Object.defineProperty(proto, 'src', {
          configurable: true,
          enumerable: true,
          get: desc.get,
          set: function (v) { desc.set.call(this, lookup(v) || v); }
        });
      }
    }
    patchSrc(HTMLImageElement.prototype);
    if (window.HTMLAudioElement) patchSrc(HTMLAudioElement.prototype);
    if (window.HTMLVideoElement) patchSrc(HTMLVideoElement.prototype);
    if (window.HTMLSourceElement) patchSrc(HTMLSourceElement.prototype);
    if (window.HTMLScriptElement) patchSrc(HTMLScriptElement.prototype);
    var _sa = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (name, value) {
      var n = String(name).toLowerCase();
      if (n === 'src' || n === 'href' || n === 'poster') {
        var b = lookup(value);
        if (b) value = b + hashOf(value);
      } else if (n === 'srcset') {
        value = rewriteSrcset(value);
      }
      return _sa.call(this, name, value);
    };
    function rewriteEl(el) {
      if (!el || el.nodeType !== 1 || !el.getAttribute) return;
      ['src', 'href', 'poster'].forEach(function (attr) {
        var v = el.getAttribute(attr);
        if (!v) return;
        var b = lookup(v);
        if (b) _sa.call(el, attr, b + hashOf(v));
      });
      var ss = el.getAttribute('srcset');
      if (ss) {
        var next = rewriteSrcset(ss);
        if (next !== ss) _sa.call(el, 'srcset', next);
      }
    }
    function rewriteTree(root) {
      if (!root) return;
      if (root.nodeType === 1) rewriteEl(root);
      if (root.querySelectorAll) {
        var list = root.querySelectorAll('[src],[href],[poster],[srcset]');
        for (var i = 0; i < list.length; i++) rewriteEl(list[i]);
      }
    }
    var ih = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
    if (ih && ih.set) {
      Object.defineProperty(Element.prototype, 'innerHTML', {
        configurable: true,
        enumerable: true,
        get: ih.get,
        set: function (v) { ih.set.call(this, v); rewriteTree(this); }
      });
    }
    var mo = new MutationObserver(function (muts) {
      for (var i = 0; i < muts.length; i++) {
        var m = muts[i];
        if (m.type === 'attributes') rewriteEl(m.target);
        var nodes = m.addedNodes;
        for (var j = 0; j < nodes.length; j++) rewriteTree(nodes[j]);
      }
    });
    var root = document.documentElement || document;
    mo.observe(root, {
      subtree: true,
      childList: true,
      attributes: true,
      attributeFilter: ['src', 'href', 'poster', 'srcset']
    });
    rewriteTree(root);
    function scrollToHash() {
      var h = location.hash;
      if (!h || h.length < 2) return;
      var id;
      try { id = decodeURIComponent(h.slice(1)); } catch (e) { id = h.slice(1); }
      var el = document.getElementById(id);
      if (el) el.scrollIntoView();
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', scrollToHash);
    else scrollToHash();
    window.addEventListener('load', scrollToHash);
    document.addEventListener('click', function (ev) {
      var a = ev.target && ev.target.closest && ev.target.closest('a');
      if (!a) return;
      if (ev.button > 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
      var href = a.getAttribute('href');
      if (!href) return;
      if (/^(mailto:|javascript:|tel:)/i.test(href)) return;
      if (/^https?:/i.test(href)) return;
      if (href.charAt(0) === '#' && !a.getAttribute('data-page')) return;
      var hash = a.getAttribute('data-hash') || '';
      if (!hash && href.indexOf('#') >= 0) hash = '#' + href.split('#').slice(1).join('#');
      var path = a.getAttribute('data-page');
      if (path) {
        path = path.split('?')[0].split('#')[0];
        if (path.indexOf('./') === 0) path = path.slice(2);
        if (path.charAt(0) === '/') path = path.slice(1);
      } else {
        var raw = href.split('?')[0].split('#')[0];
        if (raw.indexOf('./') === 0) raw = raw.slice(2);
        if (map[raw]) path = raw;
        else if (/^blob:/i.test(href)) {
          var base = href.split('#')[0].split('?')[0];
          path = (window.__blobName && window.__blobName[base]) || null;
        } else if (raw.length >= 5 && raw.slice(-5) === '.html') path = raw;
      }
      // HTML pages are opened by the parent (live map). The hook's map is
      // snapshotted before HTML blobs are created, so do not require map[path] here.
      var isPage = !!(path && path.length >= 5 && path.slice(-5) === '.html');
      if (isPage) {
        ev.preventDefault();
        try { window.parent.postMessage({ type: 'pae-go', path: path, hash: hash }, '*'); } catch (err) {}
      } else if (!/^blob:|^data:/i.test(href)) {
        var b = lookup(href);
        if (b) { ev.preventDefault(); a.href = b + hash; }
      }
    }, true);
  }

  function hookScript(map, blobName) {
    return '<script>(function(){window.__PAE_MAP=' + JSON.stringify(map) +
      ';window.__blobName=' + JSON.stringify(blobName) +
      ';(' + hookImpl.toString() + ')();})();<\/script>';
  }

  function textFrom(bytes) {
    return new TextDecoder().decode(bytes);
  }

  function mountSite(files) {
    const byPath = {};
    files.forEach((f) => { byPath[f.path] = f; });
    const map = {};
    const blobName = {};

    function put(path, bytes, type) {
      const url = URL.createObjectURL(new Blob([bytes], { type: type || mimeFor(path) }));
      map[path] = url;
      blobName[url] = path;
      return url;
    }

    Object.keys(byPath).forEach((path) => {
      const ext = (path.split('.').pop() || '').toLowerCase();
      if (ext === 'css' || ext === 'html' || ext === 'js' || ext === 'json') return;
      put(path, byPath[path].bytes);
    });

    Object.keys(byPath).forEach((path) => {
      if (!path.endsWith('.css')) return;
      const css = rewriteCss(textFrom(byPath[path].bytes), path, map);
      put(path, new TextEncoder().encode(css), 'text/css; charset=utf-8');
    });

    Object.keys(byPath).forEach((path) => {
      if (!path.endsWith('.js') && !path.endsWith('.json')) return;
      put(path, byPath[path].bytes);
    });

    const hook = hookScript(map, blobName);
    Object.keys(byPath).forEach((path) => {
      if (!path.endsWith('.html')) return;
      let html = rewriteHtml(textFrom(byPath[path].bytes), path, map);
      if (/<head[^>]*>/i.test(html)) html = html.replace(/<head[^>]*>/i, (m) => m + hook);
      else html = hook + html;
      if (!/<meta\s+name=["']robots["']/i.test(html)) {
        html = html.replace(/<head[^>]*>/i, (m) => m + '\n  <meta name="robots" content="noindex, nofollow">');
      }
      put(path, new TextEncoder().encode(html), 'text/html; charset=utf-8');
    });
    const pageUrl = map['index.html'];
    if (!pageUrl) throw new Error('no index');
    function showPage(path, hash) {
      const url = map[path];
      if (!url) return;
      let h = String(hash || '');
      if (h && h.charAt(0) !== '#') h = '#' + h;
      const onLoad = () => {
        frame.removeEventListener('load', onLoad);
        if (!h) return;
        try {
          const id = decodeURIComponent(h.slice(1));
          const doc = frame.contentDocument;
          const el = doc && id && doc.getElementById(id);
          if (el) el.scrollIntoView();
        } catch (err) {}
      };
      frame.addEventListener('load', onLoad);
      frame.src = url + h;
    }
    window.addEventListener('message', (e) => {
      if (e.source !== frame.contentWindow) return;
      const d = e.data;
      if (!d || d.type !== 'pae-go') return;
      const path = String(d.path || '').replace(/^\.\//, '').replace(/^\//, '');
      if (map[path]) showPage(path, d.hash || '');
    });
    showPage('index.html', '');
    document.body.classList.add('is-open');
  }

  async function unlock(password) {
    bar.style.display = 'block';
    bar.value = 0;
    status('Downloading…', true);
    const packed = await fetchBlob(new URL('site.bin', location.href), (p) => {
      bar.value = Math.round(p * 70);
    });
    if (packed.length < 4 + 16 + 12 + 4 + 16) throw new Error('truncated');
    const magic = String.fromCharCode(packed[0], packed[1], packed[2], packed[3]);
    if (magic !== 'PAE1') throw new Error('bad file');
    const salt = packed.subarray(4, 20);
    const iv = packed.subarray(20, 32);
    const iterations = u32(packed, 32);
    const ct = packed.subarray(36);
    status('Unlocking…', true);
    const key = await deriveKey(password, salt, iterations);
    let plain;
    try {
      const dec = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
      plain = new Uint8Array(dec);
    } catch (e) {
      throw new Error('password');
    }
    bar.value = 80;
    status('Opening…', true);
    const unzipped = await gunzip(plain);
    const files = parseArchive(unzipped);
    bar.value = 95;
    mountSite(files);
    bar.value = 100;
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const password = input.value;
    if (!password) return;
    btn.disabled = true;
    input.disabled = true;
    try {
      await unlock(password);
    } catch (err) {
      btn.disabled = false;
      input.disabled = false;
      bar.style.display = 'none';
      if (String(err && err.message) === 'password') {
        status('That password doesn’t open this preview.');
      } else {
        status('Could not open the preview. Check the connection and try again.');
        console.warn(err);
      }
      input.focus();
      input.select();
    }
  });
})();
