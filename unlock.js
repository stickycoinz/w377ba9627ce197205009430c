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

  function rewriteHtml(text, map) {
    return text.replace(/\b(src|href)=(['"])([^'"]+)\2/gi, (m, attr, q, url) => {
      const path = resolvePath(url, 'index.html');
      if (path && map[path]) return attr + '=' + q + map[path] + q;
      return m;
    });
  }

  function hookScript(map, blobName) {
    return '<script>(function(){var map=' + JSON.stringify(map) +
      ';var names=' + JSON.stringify(blobName) +
      ';window.__blobName=names;function lookup(u){if(!u)return null;var s=String(u);if(/^blob:|^data:/i.test(s))return null;var path=s.split("?")[0].split("#")[0].replace(/^\\.\\//,"");if(map[path])return map[path];try{path=new URL(s,document.baseURI).pathname.replace(/^\\//,"");}catch(e){}if(map[path])return map[path];var keys=Object.keys(map);for(var i=0;i<keys.length;i++){if(s.endsWith(keys[i])||path.endsWith(keys[i]))return map[keys[i]];}return null;}' +
      'var _fetch=window.fetch;window.fetch=function(input,init){var u=typeof input==="string"?input:(input&&input.url);var b=lookup(u);if(b)return _fetch(b,init);return _fetch.apply(this,arguments);};' +
      'var _open=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(method,url){var b=lookup(url);return _open.call(this,method,b||url,arguments[2],arguments[3],arguments[4]);};' +
      'var desc=Object.getOwnPropertyDescriptor(HTMLImageElement.prototype,"src");if(desc&&desc.set){Object.defineProperty(HTMLImageElement.prototype,"src",{configurable:true,enumerable:true,get:desc.get,set:function(v){desc.set.call(this,lookup(v)||v);}});}' +
      '})();<\/script>';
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

    const index = byPath['index.html'];
    if (!index) throw new Error('no index');
    let html = rewriteHtml(textFrom(index.bytes), map);
    const hook = hookScript(map, blobName);
    if (/<head[^>]*>/i.test(html)) html = html.replace(/<head[^>]*>/i, (m) => m + hook);
    else html = hook + html;
    const pageUrl = URL.createObjectURL(new Blob([html], { type: 'text/html; charset=utf-8' }));
    frame.src = pageUrl;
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
