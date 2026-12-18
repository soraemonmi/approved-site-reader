'use strict';

const express = require('express');
const path = require('node:path');
const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const net = require('node:net');
const { JSDOM } = require('jsdom');
const { Readability } = require('@mozilla/readability');
const sanitizeHtml = require('sanitize-html');

const app = express();
const PORT = Number(process.env.PORT) || 10000;
const APP_USER = process.env.APP_USER || '';
const APP_PASSWORD = process.env.APP_PASSWORD || '';
const ALLOWED_HOSTS = (process.env.ALLOWED_HOSTS ||
  'developer.mozilla.org,wikipedia.org,github.com,raw.githubusercontent.com')
  .split(',')
  .map((host) => host.trim().toLowerCase().replace(/^\.+|\.+$/g, ''))
  .filter(Boolean);

if (!APP_USER || !APP_PASSWORD) {
  console.error('起動できません: Renderの環境変数 APP_USER と APP_PASSWORD を設定してください。');
  process.exit(1);
}
if (ALLOWED_HOSTS.length === 0) {
  console.error('起動できません: ALLOWED_HOSTS に許可するドメインを設定してください。');
  process.exit(1);
}

// Private, loopback, link-local and other non-public address ranges are blocked.
const blockedIPs = new net.BlockList();
[
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
].forEach(([address, prefix]) => blockedIPs.addSubnet(address, prefix, 'ipv4'));
[
  ['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10],
  ['2001:db8::', 32], ['ff00::', 8]
].forEach(([address, prefix]) => blockedIPs.addSubnet(address, prefix, 'ipv6'));

function constantTimeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

// HTTP Basic Auth protects the public Render URL. /health is intentionally public
// so Render can check whether the process is alive.
app.use((req, res, next) => {
  if (req.path === '/health') return next();
  const header = req.headers.authorization || '';
  if (!header.startsWith('Basic ')) {
    res.set('WWW-Authenticate', 'Basic realm="Personal Reader", charset="UTF-8"');
    return res.status(401).send('ログインが必要です。');
  }
  let decoded = '';
  try {
    decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
  } catch {
    return res.status(401).send('認証情報を確認してください。');
  }
  const separator = decoded.indexOf(':');
  const user = separator >= 0 ? decoded.slice(0, separator) : '';
  const password = separator >= 0 ? decoded.slice(separator + 1) : '';
  if (!constantTimeEqual(user, APP_USER) || !constantTimeEqual(password, APP_PASSWORD)) {
    res.set('WWW-Authenticate', 'Basic realm="Personal Reader", charset="UTF-8"');
    return res.status(401).send('ユーザー名またはパスワードが違います。');
  }
  next();
});

// Lightweight in-memory rate limit for the page-fetch endpoint.
const requestCounts = new Map();
app.use('/api/read', (req, res, next) => {
  const now = Date.now();
  const key = req.ip;
  const item = requestCounts.get(key);
  if (!item || now - item.startedAt > 60_000) {
    requestCounts.set(key, { startedAt: now, count: 1 });
    return next();
  }
  item.count += 1;
  if (item.count > 20) return res.status(429).json({ error: 'アクセスが多すぎます。1分ほど待ってから再試行してください。' });
  next();
});

app.get('/health', (_req, res) => res.status(200).send('ok'));
app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html' }));

function isAllowedHost(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  return ALLOWED_HOSTS.some((allowed) => host === allowed || host.endsWith('.' + allowed));
}

function isBlockedAddress(address) {
  const family = net.isIP(address);
  if (!family) return true;
  return blockedIPs.check(address, family === 4 ? 'ipv4' : 'ipv6');
}

async function validateTarget(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error('URLの形式が正しくありません。');
  }
  if (url.protocol !== 'https:') throw new Error('安全のためHTTPSのページだけ閲覧できます。');
  if (url.username || url.password) throw new Error('ユーザー情報を含むURLは使えません。');
  if (!url.hostname || !isAllowedHost(url.hostname)) {
    throw new Error('このドメインは許可リストにありません: ' + (url.hostname || '(不明)'));
  }
  if (net.isIP(url.hostname)) throw new Error('IPアドレスを直接指定したURLには接続できません。');

  let records;
  try {
    records = await dns.lookup(url.hostname, { all: true, verbatim: true });
  } catch {
    throw new Error('接続先のドメインを確認できませんでした。');
  }
  if (!records.length || records.some((record) => isBlockedAddress(record.address))) {
    throw new Error('安全でない接続先の可能性があるためブロックしました。');
  }
  return url;
}

async function fetchHtml(startUrl) {
  let currentUrl = startUrl;
  for (let redirectCount = 0; redirectCount <= 4; redirectCount += 1) {
    currentUrl = await validateTarget(typeof currentUrl === 'string' ? currentUrl : currentUrl.href);
    const response = await fetch(currentUrl.href, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(12_000),
      headers: {
        'User-Agent': 'PersonalReader/1.0 (+article view)',
        'Accept': 'text/html,application/xhtml+xml;q=0.9'
      }
    });

    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get('location');
      if (!location) throw new Error('転送先を確認できませんでした。');
      if (redirectCount === 4) throw new Error('転送回数が上限を超えました。');
      currentUrl = new URL(location, currentUrl);
      continue;
    }

    if (!response.ok) throw new Error('接続先がエラーを返しました (HTTP ' + response.status + ')。');
    const contentType = response.headers.get('content-type') || '';
    if (!/text\/html|application\/xhtml\+xml/i.test(contentType)) {
      throw new Error('このページはHTMLではないため表示できません。');
    }

    const reader = response.body?.getReader();
    if (!reader) throw new Error('ページ本文を取得できませんでした。');
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > 1_500_000) {
          await reader.cancel();
          throw new Error('ページが大きすぎます (上限1.5MB)。');
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const bytes = Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)));
    const charsetMatch = contentType.match(/charset\s*=\s*["']?([^;"'\s]+)/i);
    let html;
    try {
      html = new TextDecoder(charsetMatch ? charsetMatch[1] : 'utf-8').decode(bytes);
    } catch {
      html = bytes.toString('utf8');
    }
    return { html, finalUrl: currentUrl.href };
  }
  throw new Error('ページを取得できませんでした。');
}

app.get('/api/read', async (req, res) => {
  const rawUrl = String(req.query.url || '').trim();
  if (!rawUrl || rawUrl.length > 2048) {
    return res.status(400).json({ error: 'URLを入力してください (2048文字以内)。' });
  }

  try {
    const { html, finalUrl } = await fetchHtml(rawUrl);
    const dom = new JSDOM(html, { url: finalUrl });
    const article = new Readability(dom.window.document, { charThreshold: 80 }).parse();
    dom.window.close();
    if (!article || !article.content) {
      return res.status(422).json({ error: '本文を抽出できませんでした。このページは記事形式ではない可能性があります。' });
    }

    const safeContent = sanitizeHtml(article.content, {
      allowedTags: [
        'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li',
        'blockquote', 'pre', 'code', 'strong', 'b', 'em', 'i', 'a',
        'figure', 'figcaption', 'br', 'hr', 'table', 'thead', 'tbody',
        'tr', 'th', 'td', 'sup', 'sub'
      ],
      allowedAttributes: { a: ['href', 'title'] },
      allowedSchemes: ['https', 'http', 'mailto'],
      transformTags: {
        a: sanitizeHtml.simpleTransform('a', { rel: 'noopener noreferrer', target: '_blank' })
      }
    });

    res.set('Cache-Control', 'no-store');
    return res.json({
      title: article.title || 'タイトルなし',
      byline: article.byline || '',
      siteName: article.siteName || new URL(finalUrl).hostname,
      excerpt: article.excerpt || '',
      content: safeContent,
      sourceUrl: finalUrl,
      length: article.length || 0
    });
  } catch (error) {
    const message = error?.name === 'TimeoutError'
      ? '接続がタイムアウトしました。'
      : (error?.message || 'ページを読み込めませんでした。');
    return res.status(400).json({ error: message });
  }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log('Personal Reader is listening on port ' + PORT);
  console.log('許可ドメイン: ' + ALLOWED_HOSTS.join(', '));
});