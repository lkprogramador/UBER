// Servidor Família ao vivo — Meu Copiloto (BLEKINHO BOTS)
// Sinalização WebRTC simples + localização. Sem dependências:
// usa apenas http/https nativos e WebSocket manual mínimo NÃO —
// para manter simples e auditável, este servidor usa long-polling
// HTTP para sinalização (oferta/resposta/ICE) e localização.
// Rode: node server.js  (PORT=8080) atrás de HTTPS (ex.: Caddy,
// Cloudflare Tunnel ou hospedagem gratuita com HTTPS).
// Salas expiram em 2h. Senha obrigatória em toda chamada.
const http = require('http');
const fs = require('fs');
const path = require('path');
const PORT = process.env.PORT || 8080;
const salas = new Map(); // sala -> {senha, expira, localizacao, sinais: []}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' });
  res.end(body);
}
function lerBody(req) {
  return new Promise((resolve) => {
    let d = '';
    req.on('data', (c) => { d += c; if (d.length > 200000) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(d || '{}')); }
      catch (e) { resolve({}); } });
  });
}
function salaValida(sala, senha, criar) {
  const agora = Date.now();
  let s = salas.get(sala);
  if (!s && criar && sala && senha) {
    s = { senha, expira: agora + 2 * 60 * 60 * 1000,
          localizacao: null, sinais: [], quadro: null, quadroEm: 0, audios: [] };
    salas.set(sala, s);
  }
  if (!s || s.senha !== senha || s.expira < agora) return null;
  return s;
}
setInterval(() => {
  const agora = Date.now();
  for (const [k, v] of salas) if (v.expira < agora) salas.delete(k);
}, 60000);

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  if (req.method === 'OPTIONS') return json(res, 200, {});
  if (u.pathname === '/' || u.pathname === '/familia.html') {
    const html = fs.readFileSync(path.join(__dirname, 'familia.html'));
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }
  if (u.pathname === '/localizacao' && req.method === 'POST') {
    const b = await lerBody(req);
    const s = salaValida(b.sala, b.senha, true);
    if (!s) return json(res, 403, { erro: 'sala/senha inválida ou expirada' });
    s.localizacao = { lat: b.lat, lon: b.lon, quando: b.quando || Date.now() };
    return json(res, 200, { ok: true });
  }
  if (u.pathname === '/localizacao' && req.method === 'GET') {
    const s = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), false);
    if (!s) return json(res, 403, { erro: 'sala/senha inválida ou expirada' });
    return json(res, 200, { localizacao: s.localizacao });
  }
  if (u.pathname === '/frame' && req.method === 'POST') {
    const sala = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), true);
    if (!sala) return json(res, 403, { erro: 'sala/senha inválida ou expirada' });
    const partes = []; let total = 0;
    req.on('data', (c) => { total += c.length;
      if (total > 900000) req.destroy(); else partes.push(c); });
    req.on('end', () => { sala.quadro = Buffer.concat(partes);
      sala.quadroEm = Date.now(); json(res, 200, { ok: true }); });
    return;
  }
  if (u.pathname === '/frame' && req.method === 'GET') {
    const sala = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), false);
    if (!sala) return json(res, 403, { erro: 'sala/senha inválida ou expirada' });
    if (!sala.quadro) return json(res, 404, { erro: 'aguardando vídeo' });
    if (Number(u.searchParams.get('desde') || 0) >= sala.quadroEm) { res.writeHead(204, {'Cache-Control':'no-store'}); return res.end(); }
    res.writeHead(200, { 'Content-Type': 'image/jpeg',
      'Cache-Control': 'no-store', 'X-Quadro-Em': String(sala.quadroEm) });
    return res.end(sala.quadro);
  }

  if (u.pathname === '/audio' && req.method === 'POST') {
    const sala = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), true);
    if (!sala) return json(res, 403, { erro: 'sala/senha inválida ou expirada' });
    const partes = []; let total = 0;
    req.on('data', (c) => { total += c.length;
      if (total > 200000) req.destroy(); else partes.push(c); });
    req.on('end', () => {
      sala.audios.push({ seq: Number(u.searchParams.get('seq') || 0),
        taxa: Number(u.searchParams.get('taxa') || 32000),
        quando: Date.now(), pcm: Buffer.concat(partes).toString('base64') });
      const corte = Date.now() - 8000;
      sala.audios = sala.audios.filter((a) => a.quando > corte).slice(-60);
      json(res, 200, { ok: true });
    });
    return;
  }
  if (u.pathname === '/audio' && req.method === 'GET') {
    const sala = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), false);
    if (!sala) return json(res, 403, { erro: 'sala/senha inválida ou expirada' });
    const desde = Number(u.searchParams.get('desde') || 0);
    const ultimoSeq = sala.audios.length ? sala.audios[sala.audios.length-1].seq : 0;
    return json(res, 200, { ultimoSeq, audios: desde < 0 ? [] : sala.audios.filter((a) => a.seq > desde).slice(-8) });
  }
  // Sinalização WebRTC por long-polling: quem envia marca "de"
  // (motorista/familia); quem busca pede sinais do outro lado.
  if (u.pathname === '/sinal' && req.method === 'POST') {
    const b = await lerBody(req);
    const s = salaValida(b.sala, b.senha, true);
    if (!s) return json(res, 403, { erro: 'sala/senha inválida ou expirada' });
    s.sinais.push({ de: b.de, dados: b.dados, quando: Date.now() });
    if (s.sinais.length > 200) s.sinais.splice(0, s.sinais.length - 200);
    return json(res, 200, { ok: true });
  }
  if (u.pathname === '/sinal' && req.method === 'GET') {
    const s = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), false);
    if (!s) return json(res, 403, { erro: 'sala/senha inválida ou expirada' });
    const para = u.searchParams.get('para');
    const desde = Number(u.searchParams.get('desde') || 0);
    const out = s.sinais.filter((x) => x.de !== para && x.quando > desde);
    return json(res, 200, { sinais: out, agora: Date.now() });
  }
  return json(res, 404, { erro: 'não encontrado' });
});
server.listen(PORT, () => console.log('Família ao vivo na porta ' + PORT));
