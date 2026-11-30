(() => {
  const form = document.getElementById('gate');
  const input = document.getElementById('pw');
  const btn = document.getElementById('go');
  const msg = document.getElementById('msg');
  const bar = document.getElementById('bar');
  const CACHE = 'unlocked-v1';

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
    bar.value = 90;
    const cache = await caches.open(CACHE);
    const existing = await cache.keys();
    await Promise.all(existing.map((k) => cache.delete(k)));
    const base = new URL('./', location.href);
    await Promise.all(files.map((f) => {
      const url = new URL(f.path, base);
      const headers = {
        'Content-Type': mimeFor(f.path),
        'X-Robots-Tag': 'noindex, nofollow, noarchive',
        'Cache-Control': 'no-store'
      };
      return cache.put(url, new Response(f.bytes, { headers }));
    }));
    bar.value = 100;
    const reg = await navigator.serviceWorker.register(new URL('sw.js', location.href), { scope: './' });
    await navigator.serviceWorker.ready;
    if (!navigator.serviceWorker.controller) {
      await new Promise((resolve) => {
        navigator.serviceWorker.addEventListener('controllerchange', resolve, { once: true });
        setTimeout(resolve, 1500);
      });
    }
    location.reload();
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
