// Servidor Família ao vivo — Me Monitora (BLEKINHO BOTS)
// Sinalização WebRTC simples + localização. Sem dependências:
// usa apenas http/https nativos e WebSocket manual mínimo NÃO —
// para manter simples e auditável, este servidor usa long-polling
// HTTP para sinalização (oferta/resposta/ICE) e localização.
// Rode: node server.js  (PORT=8080) atrás de HTTPS (ex.: Caddy,
// Cloudflare Tunnel ou hospedagem gratuita com HTTPS).
// Sem expiracao enquanto motorista conectado/ativo; limpeza so apos inatividade longa. Senha obrigatoria.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const PORT = process.env.PORT || 8080;
const salas = new Map(); // sala -> {senha, expira, localizacao, sinais: []}
// v4.4.26 REVOGAR LINK: sala revogada fica marcada aqui (hash da
// senha, nunca a senha) e NUNCA mais e recriada - nem pelo papel
// motorista. Quem abrir o link antigo recebe 403 link_revogado em
// todos os endpoints. Marca dura 90 dias em memoria (servidor
// reiniciar limpa; o app ja trocou para sala/senha novas, entao o
// link antigo nao volta a mostrar o motorista).
const revogadas = new Map(); // sala -> {senhaHash, quando}
const REVOGADA_VALIDADE_MS = 90 * 24 * 60 * 60 * 1000;
function hashSenha(senha) {
  return crypto.createHash('sha256').update(String(senha || '')).digest('hex');
}
// v1.0.12 ultimos dados persistidos em disco (sobrevive reinicio/
// queda/celular perdido): senha so como hash, localizacao e ultimo
// quadro frontal/traseira (base64). Revogar apaga.
const DIR_SEGMENTOS = process.env.SEGMENTOS_DIR || path.join(__dirname,'segmentos-temp');
const ARQ_ULTIMOS = process.env.ULTIMOS_ARQUIVO || path.join(__dirname,'dados-ultimos.json');
let persistTimer=null;
function persistir(){
  if(persistTimer) return;
  persistTimer=setTimeout(()=>{persistTimer=null;
    try{ const out={};
      for(const [k,v] of salas){ if(revogadas.has(k)) continue; if(!v.localizacao&&!v.quadros) continue;
        out[k]={senhaHash:v.senhaHash||hashSenha(v.senha),localizacao:v.localizacao,
          ultimaAtividadeMotorista:v.ultimaAtividadeMotorista,
          desconectadoEm:v.desconectadoEm||0,fraseAdministrador:v.fraseAdministrador||'',
          quadros:v.quadros?{frente:v.quadros.frente?{em:v.quadros.frente.em,jpg:v.quadros.frente.jpg.toString('base64')}:null,
            tras:v.quadros.tras?{em:v.quadros.tras.em,jpg:v.quadros.tras.jpg.toString('base64')}:null}:null};}
      out.__revogadas={}; for(const [k,v] of revogadas) out.__revogadas[k]=v;
      fs.writeFileSync(ARQ_ULTIMOS+'.tmp',JSON.stringify(out),{mode:0o600});
      fs.renameSync(ARQ_ULTIMOS+'.tmp',ARQ_ULTIMOS);
    }catch(e){console.log('persistir ultimos falhou: '+e.message);}
  },2000);
}
function carregarUltimos(){
  try{ const out=JSON.parse(fs.readFileSync(ARQ_ULTIMOS,'utf8'));
    if(out.__revogadas) for(const k of Object.keys(out.__revogadas)) revogadas.set(k,out.__revogadas[k]);
    for(const k of Object.keys(out)){ if(k==='__revogadas') continue; const v=out[k];
      const q=v.quadros?{frente:v.quadros.frente?{em:v.quadros.frente.em,jpg:Buffer.from(v.quadros.frente.jpg,'base64')}:null,
        tras:v.quadros.tras?{em:v.quadros.tras.em,jpg:Buffer.from(v.quadros.tras.jpg,'base64')}:null}:null;
      salas.set(k,{senha:null,senhaHash:v.senhaHash,expira:Date.now()+30*24*3600*1000,
        ultimaAtividadeMotorista:v.ultimaAtividadeMotorista||0,
        desconectadoEm:v.desconectadoEm||0,fraseAdministrador:v.fraseAdministrador||'',
        localizacao:v.localizacao||null,
        sinais:[],quadro:q&&q.frente?q.frente.jpg:null,quadroEm:q&&q.frente?q.frente.em:0,
        quadros:q,audios:[],clientes:new Set(),espectadores:new Map()});}
    console.log('ultimos dados restaurados: '+Object.keys(out).length+' sala(s)');
  }catch(e){}
}
function linkRevogado(sala, senha) {
  const r = revogadas.get(sala);
  return !!r && r.senhaHash === hashSenha(senha);
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8',
    'Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Cache-Control':'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' });
  res.end(body);
}
function lerBody(req) {
  return new Promise((resolve) => {
    let d = ''; let feito=false;
    const fim=(v)=>{ if(!feito){feito=true;resolve(v);} };
    req.on('data', (c) => { d += c; if (d.length > 200000){ fim({}); req.destroy(); } });
    req.on('end', () => { try { fim(JSON.parse(d || '{}')); }
      catch (e) { fim({}); } });
    req.on('error',()=>fim({})); req.on('close',()=>fim({}));
    setTimeout(()=>fim({}),10000).unref();
  });
}
function salaValida(sala, senha, criar) {
  if (revogadas.has(sala)) return null; // link revogado: nunca recria
  const agora = Date.now();
  let s = salas.get(sala);
  if (!s && criar && sala && senha) {
    s = { senha, expira: agora + 24 * 60 * 60 * 1000, ultimaAtividadeMotorista: agora,
          localizacao: null, sinais: [], quadro: null, quadroEm: 0, quadros: null, senhaHash: hashSenha(senha), audios: [], clientes: new Set(), espectadores: new Map() };
    salas.set(sala, s);
  }
  const hashOk=s&&crypto.timingSafeEqual(Buffer.from(hashSenha(senha||'')),(Buffer.from(s.senhaHash||hashSenha(s.senha||''))));
  if (!s || !hashOk) return null;
  if (criar && !s.senha) s.senha = senha;
  const motoristaConectado=[...s.clientes].some((c)=>c.papel==='motorista');
  if (s.expira < agora && !motoristaConectado) return null;
  if (criar) { s.expira = agora + 24 * 60 * 60 * 1000; s.ultimaAtividadeMotorista = agora; s.desconectadoEm = 0; s.fraseAdministrador = ''; }
  return s;
}
setInterval(() => {
  const agora = Date.now();
  for (const [k, v] of salas) {
    const motoristaConectado=[...v.clientes].some((c)=>c.papel==='motorista');
    if (!motoristaConectado && v.expira < agora && !(v.localizacao||v.quadros)) salas.delete(k);
  }
  for (const [k, v] of revogadas) {
    if (agora - v.quando > REVOGADA_VALIDADE_MS) revogadas.delete(k);
  }
}, 60000);
// Recusa padrao: distingue link revogado (pagina mostra mensagem
// clara e para de tentar) de senha errada/sala inexistente.
function recusar(res, sala, senha) {
  if (linkRevogado(sala, senha))
    return json(res, 403, { erro: 'link_revogado' });
  return json(res, 403, { erro: 'sala/senha inválida ou expirada' });
}

// v1.0.42 conversa AUTOMATICA, sem ajuste manual:
// 0 pessoas = privado sem ninguem; 1 = privado so com ela;
// 2+ = canal aberto para todos. Trava manual opcional do
// motorista (privar/abrir na mao) vale na sessao; se a pessoa
// da trava sair, o automatico reassume. Troca 1<->2+ confirma
// por ~4s p/ recarregar a pagina nao abrir/fechar a toa.
function conversaDe(s) {
  if (!s.conversa) s.conversa = { modo: 'privado', selecionadoId: '',
    selecionadoNome: '', atualizadoEm: 0, automatico: true,
    pessoasAplicadas: 0, candidata: '', candidataDesde: 0 };
  if (s.conversa.automatico === undefined) s.conversa.automatico = true;
  return s.conversa;
}
function alvoAutomatico(pessoas) {
  if (pessoas.length === 1) return { modo: 'privado',
    selecionadoId: pessoas[0].id, selecionadoNome: pessoas[0].nome || '' };
  if (pessoas.length >= 2) return { modo: 'todos',
    selecionadoId: '', selecionadoNome: '' };
  return { modo: 'privado', selecionadoId: '', selecionadoNome: '' };
}
function recalcAutomatico(s, imediato) {
  const c = conversaDe(s);
  const pessoas = listaPessoas(s);
  if (!c.automatico) {
    const travaValida = c.modo === 'todos'
      || !c.selecionadoId
      || pessoas.some((p) => p.id === c.selecionadoId);
    if (travaValida) return c;
    c.automatico = true; imediato = true; // pessoa da trava saiu
  }
  const alvo = alvoAutomatico(pessoas);
  const assinatura = alvo.modo + '|' + alvo.selecionadoId;
  const atual = c.modo + '|' + (c.selecionadoId || '');
  if (assinatura === atual) {
    c.candidata = ''; c.candidataDesde = 0;
    c.pessoasAplicadas = pessoas.length;
    s.vozRetorno = pessoas.length > 0;
    return c;
  }
  const primeiraEntrada = (c.pessoasAplicadas || 0) === 0 && pessoas.length > 0;
  const agora = Date.now();
  if (!imediato && !primeiraEntrada) {
    if (c.candidata !== assinatura) {
      c.candidata = assinatura; c.candidataDesde = agora; return c;
    }
    if (agora - c.candidataDesde < 4000) return c;
  }
  c.modo = alvo.modo; c.selecionadoId = alvo.selecionadoId;
  c.selecionadoNome = alvo.selecionadoNome;
  c.pessoasAplicadas = pessoas.length;
  c.candidata = ''; c.candidataDesde = 0;
  c.atualizadoEm = agora;
  s.vozRetorno = pessoas.length > 0;
  return c;
}
function aplicarConversa(s, modo, selecionadoId, selecionadoNome, automatico) {
  const c = conversaDe(s);
  if (automatico === true) {
    c.automatico = true;
    return recalcAutomatico(s, true);
  }
  // manual explicito (trava opcional) ou app antigo sem campo
  c.automatico = false;
  c.modo = modo === 'todos' ? 'todos' : 'privado';
  c.selecionadoId = String(selecionadoId || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80);
  c.selecionadoNome = String(selecionadoNome || '').replace(/[\r\n\t"\\]/g, ' ').trim().slice(0, 40);
  if (c.modo === 'todos') { c.selecionadoId = ''; c.selecionadoNome = ''; }
  c.candidata = ''; c.candidataDesde = 0;
  c.atualizadoEm = Date.now();
  return c;
}
function aplicativoAtivo(s) {
  const ultimo = s.ultimaAtividadeMotorista || 0;
  return !!ultimo && Date.now() - ultimo <= 25000
    && !(s.desconectadoEm && s.desconectadoEm >= ultimo);
}
function podeFalar(s, viewerId) {
  recalcAutomatico(s, false);
  // Falar so com o aplicativo do motorista ativo/monitorando.
  if (!aplicativoAtivo(s) || !s.vozRetorno) return false;
  const c = conversaDe(s);
  return c.modo !== 'privado' || (!!c.selecionadoId && c.selecionadoId === viewerId);
}
function podeOuvirMotorista(s, viewerId) {
  recalcAutomatico(s, false);
  if (!aplicativoAtivo(s)) return false;
  const c = conversaDe(s);
  return c.modo !== 'privado' || (!!c.selecionadoId && c.selecionadoId === viewerId);
}
function listaPessoas(s) {
  const corte = Date.now() - 10000;
  for (const [k, v] of s.espectadores) {
    const ultimo = typeof v === 'number' ? v : v.ultimo;
    if (ultimo < corte) s.espectadores.delete(k);
  }
  return [...s.espectadores.entries()].map(([id, v]) => ({
    id, nome: (typeof v === 'object' && v.nome) || '',
    desde: (typeof v === 'object' && v.desde) || (typeof v === 'number' ? v : Date.now()),
  })).sort((a, b) => a.desde - b.desde);
}
// v1.0.32 status do motorista p/ TODOS no dashboard:
// online (sinal <20s) | offline (caiu sem senha, aguardando
// reconexao automatica) | desconectado (encerrou com senha,
// com frase do administrador). Ultimos dados sempre mantidos.
function motoristaJson(s) {
  const agora = Date.now();
  const ultimo = s.ultimaAtividadeMotorista || 0;
  const idadeSeg = ultimo ? Math.max(0, Math.round((agora - ultimo) / 1000)) : -1;
  let estado = 'offline';
  if (s.desconectadoEm && s.desconectadoEm >= ultimo) estado = 'desconectado';
  else if (idadeSeg >= 0 && idadeSeg <= 20) estado = 'online';
  return { estado, ultimoSinalEm: ultimo, idadeSeg,
    desconectadoEm: s.desconectadoEm || 0,
    fraseAdministrador: estado === 'desconectado' ? (s.fraseAdministrador || '') : '' };
}
function presencaJson(s, viewerId) {
  recalcAutomatico(s, false);
  const pessoas = listaPessoas(s);
  const c = conversaDe(s);
  const out = { assistindo: pessoas.length, pessoas, motorista: motoristaJson(s),
    conversa: { modo: c.modo, selecionadoId: c.selecionadoId,
      selecionadoNome: c.selecionadoNome, atualizadoEm: c.atualizadoEm,
      automatico: c.automatico !== false },
    vozRetorno: !!s.vozRetorno, aplicativoAtivo: aplicativoAtivo(s) };
  if (viewerId !== undefined) out.voce = {
    podeFalar: podeFalar(s, viewerId),
    podeOuvirMotorista: podeOuvirMotorista(s, viewerId) };
  return out;
}

// ---- LiveKit (WebRTC) -------------------------------------------------
// O segredo (LIVEKIT_API_SECRET) vive SÓ no ambiente do servidor
// (Render > Environment). Nunca vai para o app, para a página da
// família nem para logs. Sem as três variáveis, /livekit-token
// responde 503 e app/página caem para o fallback JPEG atual.
const TOKEN_TTL_SEG = 12 * 60 * 60; // v1.0.18 12h: reconexao longa nao cai por token expirado (publicar servidor)
const tokenTentativas = new Map(); // "ip|sala" -> [timestamps ms]
const TOKEN_LIMITE = 30;           // pedidos por minuto por IP+sala

function livekitConfig() {
  const url = process.env.LIVEKIT_URL || '';
  const apiKey = process.env.LIVEKIT_API_KEY || '';
  const apiSecret = process.env.LIVEKIT_API_SECRET || '';
  if (!url || !apiKey || !apiSecret) return null;
  return { url, apiKey, apiSecret };
}
function base64url(dados) {
  return Buffer.from(dados).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
// JWT HS256 no formato que o LiveKit espera, só com crypto nativo:
// iss = API key, sub = identidade, video = grants da sala.
function assinarTokenLiveKit(cfg, identidade, nome, salaLiveKit, motorista, vozRetorno) {
  const agora = Math.floor(Date.now() / 1000);
  const cabecalho = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const corpo = base64url(JSON.stringify({
    iss: cfg.apiKey,
    sub: identidade,
    name: nome,
    jti: identidade + '-' + crypto.randomBytes(6).toString('hex'),
    nbf: agora - 10,
    iat: agora,
    exp: agora + TOKEN_TTL_SEG,
    video: {
      roomJoin: true,
      room: salaLiveKit,
      canPublish: motorista || !!vozRetorno,
      canSubscribe: true,
      canPublishData: motorista || !!vozRetorno,
    },
  }));
  const assinatura = crypto.createHmac('sha256', cfg.apiSecret)
    .update(cabecalho + '.' + corpo).digest();
  return cabecalho + '.' + corpo + '.' + base64url(assinatura);
}
// Nome da sala no LiveKit: estável para a mesma sala do link fixo,
// mas não óbvio nem derivável sem o segredo do servidor.
function salaLiveKitDe(cfg, sala) {
  const h = crypto.createHmac('sha256', cfg.apiSecret)
    .update('copiloto:' + sala).digest('hex').slice(0, 24);
  return 'copiloto-' + h;
}
// Apaga a sala no LiveKit (derruba motorista e familia da sala
// antiga na revogacao). Melhor esforco: sem config ou se a API
// falhar, novos acessos ja estao bloqueados pela marca revogada;
// quem ja estava dentro sai ao desconectar/expirar o token (2h).
function apagarSalaLiveKit(sala) {
  const cfg = livekitConfig();
  if (!cfg) return;
  try {
    const room = salaLiveKitDe(cfg, sala);
    const agora = Math.floor(Date.now() / 1000);
    const cabecalho = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const corpo = base64url(JSON.stringify({
      iss: cfg.apiKey, sub: 'servidor-familia', nbf: agora - 10,
      iat: agora, exp: agora + 300,
      video: { roomAdmin: true, room },
    }));
    const assinatura = crypto.createHmac('sha256', cfg.apiSecret)
      .update(cabecalho + '.' + corpo).digest();
    const token = cabecalho + '.' + corpo + '.' + base64url(assinatura);
    const host = cfg.url.replace(/^wss:/, 'https:').replace(/^ws:/, 'http:');
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 8000);
    fetch(host + '/twirp/livekit.RoomService/DeleteRoom', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json',
        Authorization: 'Bearer ' + token },
      body: JSON.stringify({ room }),
      signal: ctrl.signal,
    }).then((r) => {
      console.log('revogar: LiveKit DeleteRoom HTTP ' + r.status);
    }).catch((e) => {
      console.log('revogar: LiveKit DeleteRoom falhou: ' + e.message);
    }).finally(() => clearTimeout(t));
  } catch (e) {
    console.log('revogar: LiveKit DeleteRoom erro: ' + e.message);
  }
}
function ipDoPedido(req) {
  // Atrás do Render o IP real vem em X-Forwarded-For (primeiro da lista).
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || req.socket.remoteAddress || 'desconhecido';
}
function tokenRateLimitOk(req, sala) {
  const chave = ipDoPedido(req) + '|' + sala;
  const agora = Date.now();
  const recentes = (tokenTentativas.get(chave) || [])
    .filter((t) => agora - t < 60000);
  if (recentes.length >= TOKEN_LIMITE) {
    tokenTentativas.set(chave, recentes);
    return false;
  }
  recentes.push(agora);
  tokenTentativas.set(chave, recentes);
  if (tokenTentativas.size > 5000) { // poda simples p/ não crescer sem fim
    for (const [k, v] of tokenTentativas) {
      if (!v.length || agora - v[v.length - 1] >= 60000) tokenTentativas.delete(k);
    }
  }
  return true;
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  if (req.method === 'OPTIONS') return json(res, 200, {});
  if (u.pathname === '/' || u.pathname === '/familia.html') {
    // v1.0.31 dashboard Me Monitora: no-store p/ a familia pegar a
    // pagina nova na hora, sem cache velho no navegador.
    const html = fs.readFileSync(path.join(__dirname, 'familia.html'));
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store','Referrer-Policy':'no-referrer',
      'X-Content-Type-Options':'nosniff','X-Frame-Options':'SAMEORIGIN' });
    return res.end(html);
  }
  // Token LiveKit: motorista (publica câmera+áudio, pode criar a sala
  // como nos outros endpoints) ou família (só assiste, sala precisa
  // já existir). Mesma sala/senha do link fixo familia.html?sala=&senha=.
  if (u.pathname === '/livekit-token' && req.method === 'POST') {
    const b = await lerBody(req);
    const sala = typeof b.sala === 'string' ? b.sala.slice(0, 80) : '';
    const senha = typeof b.senha === 'string' ? b.senha.slice(0, 80) : '';
    const papel = b.papel;
    if (!sala || !senha || (papel !== 'motorista' && papel !== 'familia')) {
      return json(res, 400, { erro: 'pedido_invalido' });
    }
    if (!tokenRateLimitOk(req, sala)) {
      res.setHeader('Retry-After', '60');
      return json(res, 429, { erro: 'muitas_tentativas' });
    }
    const cfg = livekitConfig();
    if (!cfg) return json(res, 503, { erro: 'livekit_nao_configurado' });
    const motorista = papel === 'motorista';
    const s = salaValida(sala, senha, motorista);
    if (!s) return recusar(res, sala, senha);
    // v1.0.28 identidade estavel por espectador (viewerId da
    // pagina, salvo no navegador): o app reconhece quem e a
    // pessoa selecionada e so assina o audio dela no privado.
    const viewerId = String(b.viewer || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80);
    const identidade = motorista
      ? 'motorista'
      : 'familia-' + (viewerId || crypto.randomBytes(6).toString('hex'));
    const nome = String(b.nome || (motorista ? 'Motorista' : 'Família'))
      .replace(/[\r\n\t"\\]/g, ' ').trim().slice(0, 40) || 'Família';
    const room = salaLiveKitDe(cfg, sala);
    const publicar = motorista || podeFalar(s, viewerId);
    const token = assinarTokenLiveKit(cfg, identidade, nome, room, motorista, publicar);
    res.setHeader('Cache-Control', 'no-store');
    return json(res, 200, {
      ok: true, url: cfg.url, token, room, identity: identidade,
      expiresIn: TOKEN_TTL_SEG, vozRetorno: motorista || !!s.vozRetorno,
      podeFalar: publicar, podeOuvirMotorista: motorista || podeOuvirMotorista(s, viewerId),
      conversa: (() => { const c = conversaDe(s); return {
        modo: c.modo, selecionadoId: c.selecionadoId,
        selecionadoNome: c.selecionadoNome,
        automatico: c.automatico !== false }; })(),
    });
  }
  if (u.pathname === '/localizacao' && req.method === 'POST') {
    const b = await lerBody(req);
    const s = salaValida(b.sala, b.senha, true);
    if (!s) return recusar(res, b.sala, b.senha);
    const lat = Number(b.lat), lon = Number(b.lon);
    if (!Number.isFinite(lat) || !Number.isFinite(lon)
        || Math.abs(lat) > 90 || Math.abs(lon) > 180)
      return json(res, 400, { erro: 'coordenada invalida' });
    s.localizacao = { lat, lon,
      quando: Math.min(Number(b.quando) || Date.now(), Date.now()), // v1.0.45 relogio cliente nao finge frescor
      precisao: Math.max(0, Math.round(Number(b.precisao) || 0)),
      // -1 = GPS sem leitura de velocidade (pagina mostra --);
      // teto de 70 m/s (252 km/h) contra valor absurdo.
      velocidade: (b.velocidade === undefined || b.velocidade === null
        || Number(b.velocidade) < 0) ? -1
        : Math.min(70, Number(b.velocidade) || 0),
      rua: String(b.rua || '').slice(0, 160),
      // v1.0.35 sinal real do celular do motorista
      redeTipo: String(b.redeTipo || '').slice(0, 20),
      operadora: String(b.operadora || '').slice(0, 40),
      sinalNivel: Math.max(-1, Math.min(4, Number(b.sinalNivel ?? -1))),
      sinalDbm: Math.max(-160, Math.min(0, Number(b.sinalDbm) || 0)),
      fpsUpload: Math.max(0, Math.min(60, Number(b.fpsUpload) || 0)),
      kbpsUpload: Math.max(0, Math.min(20000, Number(b.kbpsUpload) || 0)),
      limitacao: String(b.limitacao || '').slice(0, 20),
      autoPerfil: String(b.autoPerfil || '').slice(0, 30),
      autoRotulo: String(b.autoRotulo || '').slice(0, 160),
      // v4.4.33 zona atual + lado do deslocamento p/ legenda
      zonaDirecao: String(b.zonaDirecao || '').slice(0, 200) };
    if (typeof b.conversaAutomatico === 'boolean') {
      // v1.0.42 automatico nao e sobrescrito pelo modo antigo
      // que o app ainda tinha antes da leitura de presenca.
      if (b.conversaAutomatico) { conversaDe(s).automatico = true; recalcAutomatico(s, false); }
      else aplicarConversa(s, b.conversaModo, b.conversaSelecionadoId, b.conversaSelecionadoNome, false);
      if (!b.conversaAutomatico && typeof b.vozRetorno === 'boolean') s.vozRetorno = b.vozRetorno;
    } else {
      if (typeof b.vozRetorno === 'boolean') s.vozRetorno = b.vozRetorno;
      if (typeof b.conversaModo === 'string')
        aplicarConversa(s, b.conversaModo, b.conversaSelecionadoId, b.conversaSelecionadoNome, false);
    }
    s.ultimaAtividadeMotorista = Date.now(); persistir();
    return json(res, 200, { ok: true });
  }
  if (u.pathname === '/localizacao' && req.method === 'GET') {
    const s = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), false);
    if (!s) return recusar(res, u.searchParams.get('sala'), u.searchParams.get('senha'));
    return json(res, 200, { localizacao: s.localizacao, ultimaAtividadeMotorista: s.ultimaAtividadeMotorista||0, quadroFrenteEm: s.quadros&&s.quadros.frente?s.quadros.frente.em:0, quadroTrasEm: s.quadros&&s.quadros.tras?s.quadros.tras.em:0, vozRetorno: !!s.vozRetorno, conversa: (() => { recalcAutomatico(s,false); const c=conversaDe(s); return { modo:c.modo, selecionadoId:c.selecionadoId, selecionadoNome:c.selecionadoNome, automatico:c.automatico!==false }; })(), motorista: motoristaJson(s), agora: Date.now() });
  }
  if (u.pathname === '/frame' && req.method === 'POST') {
    const sala = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), true);
    if (!sala) return recusar(res, u.searchParams.get('sala'), u.searchParams.get('senha'));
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
    if (!sala) return recusar(res, u.searchParams.get('sala'), u.searchParams.get('senha'));
    if (!sala.quadro) return json(res, 404, { erro: 'aguardando vídeo' });
    if (Number(u.searchParams.get('desde') || 0) >= sala.quadroEm) { res.writeHead(204, {'Cache-Control':'no-store'}); return res.end(); }
    res.writeHead(200, { 'Content-Type': 'image/jpeg',
      'Cache-Control': 'no-store', 'X-Quadro-Em': String(sala.quadroEm) });
    return res.end(sala.quadro);
  }

  if (u.pathname === '/ultimo-quadro' && req.method === 'POST') {
    const sala = salaValida(u.searchParams.get('sala'), u.searchParams.get('senha'), true);
    if (!sala) return recusar(res, u.searchParams.get('sala'), u.searchParams.get('senha'));
    const cam = u.searchParams.get('camera') === 'tras' ? 'tras' : 'frente';
    const partes=[]; let total=0;
    req.on('data',(c)=>{total+=c.length; if(total>900000)req.destroy(); else partes.push(c);});
    req.on('end',()=>{ if(!sala.quadros) sala.quadros={frente:null,tras:null};
      sala.quadros[cam]={em:Number(u.searchParams.get('quando'))||Date.now(),jpg:Buffer.concat(partes)};
      sala.ultimaAtividadeMotorista=Date.now(); persistir();
      json(res,200,{ok:true,camera:cam}); });
    return;
  }
  if (u.pathname === '/ultimo-quadro' && req.method === 'GET') {
    const sala = salaValida(u.searchParams.get('sala'), u.searchParams.get('senha'), false);
    if (!sala) return recusar(res, u.searchParams.get('sala'), u.searchParams.get('senha'));
    const cam = u.searchParams.get('camera') === 'tras' ? 'tras' : 'frente';
    const q = sala.quadros && sala.quadros[cam];
    if (!q) return json(res,404,{erro:'sem ultimo quadro'});
    res.writeHead(200,{'Content-Type':'image/jpeg','Cache-Control':'no-store','X-Quadro-Em':String(q.em)});
    return res.end(q.jpg);
  }

  // v1.0.15 segmentos 30s temporarios p/ download protegido.
  // Arquivo em disco efemero, lista/download so com sala+senha,
  // ultimos 4 por camera, expira 24h. Drive segue arquivo principal.
  if (u.pathname === '/segmento' && req.method === 'POST') {
    const salaNome=u.searchParams.get('sala'), senha=u.searchParams.get('senha');
    const sala=salaValida(salaNome,senha,true);
    if(!sala) return recusar(res,salaNome,senha);
    const cam=u.searchParams.get('camera')==='tras'?'tras':'frente';
    const nome=String(u.searchParams.get('nome')||'segmento.mp4').replace(/[^A-Za-z0-9._-]/g,'_').slice(0,120);
    const id=Date.now().toString(36)+'-'+crypto.randomBytes(6).toString('hex');
    const dir=path.join(DIR_SEGMENTOS,hashSenha(salaNome).slice(0,24));
    try{fs.mkdirSync(dir,{recursive:true});}catch(e){}
    const arq=path.join(dir,id+'.mp4'); const out=fs.createWriteStream(arq);
    let total=0, grande=false;
    req.on('data',(c)=>{total+=c.length; if(total>25*1024*1024){grande=true;try{out.destroy();fs.unlinkSync(arq);}catch(e){} req.destroy();} else out.write(c);});
    req.on('end',()=>{out.end(()=>{ if(grande){try{fs.unlinkSync(arq)}catch(e){} return json(res,413,{erro:'segmento grande'});}
      if(!sala.segmentos)sala.segmentos=[];
      sala.segmentos.push({id,camera:cam,nome,quando:Math.min(Number(u.searchParams.get('quando'))||Date.now(),Date.now()),bytes:total,arq});
      const corte=Date.now()-24*3600*1000;
      for(const sgm of sala.segmentos.filter(x=>x.quando<corte)){try{fs.unlinkSync(sgm.arq)}catch(e){}}
      sala.segmentos=sala.segmentos.filter(x=>x.quando>=corte);
      for(const c2 of ['frente','tras']){const lista=sala.segmentos.filter(x=>x.camera===c2).sort((a,b2)=>b2.quando-a.quando);
        for(const velho of lista.slice(4)){try{fs.unlinkSync(velho.arq)}catch(e){} sala.segmentos=sala.segmentos.filter(x=>x!==velho);}}
      sala.ultimaAtividadeMotorista=Date.now();
      json(res,200,{ok:true,id,camera:cam,bytes:total});});});
    return;
  }
  if (u.pathname === '/segmentos' && req.method === 'GET') {
    const sala=salaValida(u.searchParams.get('sala'),u.searchParams.get('senha'),false);
    if(!sala) return recusar(res,u.searchParams.get('sala'),u.searchParams.get('senha'));
    const corte=Date.now()-24*3600*1000;
    const lista=(sala.segmentos||[]).filter(x=>x.quando>=corte&&fs.existsSync(x.arq))
      .sort((a,b2)=>b2.quando-a.quando).slice(0,8)
      .map(x=>({id:x.id,camera:x.camera,nome:x.nome,quando:x.quando,bytes:x.bytes}));
    return json(res,200,{segmentos:lista});
  }
  if (u.pathname === '/segmento' && req.method === 'GET') {
    const sala=salaValida(u.searchParams.get('sala'),u.searchParams.get('senha'),false);
    if(!sala) return recusar(res,u.searchParams.get('sala'),u.searchParams.get('senha'));
    const sgm=(sala.segmentos||[]).find(x=>x.id===u.searchParams.get('id'));
    if(!sgm||!fs.existsSync(sgm.arq)||sgm.quando<Date.now()-24*3600*1000)
      return json(res,404,{erro:'segmento nao encontrado ou expirado'});
    res.writeHead(200,{'Content-Type':'video/mp4','Content-Length':fs.statSync(sgm.arq).size,
      'Content-Disposition':'attachment; filename="'+sgm.nome+'"','Cache-Control':'no-store'});
    return fs.createReadStream(sgm.arq).pipe(res);
  }
  if (u.pathname === '/audio' && req.method === 'POST') {
    const sala = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), true);
    if (!sala) return recusar(res, u.searchParams.get('sala'), u.searchParams.get('senha'));
    const partes = []; let total = 0;
    req.on('data', (c) => { total += c.length;
      if (total > 200000) req.destroy(); else partes.push(c); });
    req.on('end', () => {
      const corpo = Buffer.concat(partes);
      if (u.searchParams.get('formato') === 'adpcm') {
        // Lote de pacotes fixos de 811 bytes: seq(4) taxa(2) pred(2) idx(1) rms(2) adpcm(800)
        for (let i = 0; i + 11 <= corpo.length; i += 811) {
          const p = corpo.slice(i, Math.min(i + 811, corpo.length));
          if (p.length < 100) break;
          sala.audios.push({ seq: p.readUInt32BE(0), taxa: p.readUInt16BE(4),
            rms: p.readUInt16BE(9), formato: 'adpcm', quando: Date.now(),
            pacote: p.toString('base64') });
        }
      } else {
        sala.audios.push({ seq: Number(u.searchParams.get('seq') || 0),
          taxa: Number(u.searchParams.get('taxa') || 32000),
          quando: Date.now(), pcm: corpo.toString('base64') });
      }
      const corte = Date.now() - 8000;
      sala.audios = sala.audios.filter((a) => a.quando > corte).slice(-120);
      json(res, 200, { ok: true });
    });
    return;
  }
  if (u.pathname === '/audio' && req.method === 'GET') {
    const sala = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), false);
    if (!sala) return recusar(res, u.searchParams.get('sala'), u.searchParams.get('senha'));
    const desde = Number(u.searchParams.get('desde') || 0);
    const ultimoSeq = sala.audios.length ? sala.audios[sala.audios.length-1].seq : 0;
    return json(res, 200, { ultimoSeq, audios: desde < 0 ? [] : sala.audios.filter((a) => a.seq > desde).slice(-30) });
  }
  if (u.pathname === '/presenca' && req.method === 'POST') {
    const b = await lerBody(req);
    const s = salaValida(b.sala, b.senha, false);
    if (!s) return recusar(res, b.sala, b.senha);
    const id = String(b.viewer || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80);
    const nome = String(b.nome || '').replace(/[\r\n\t"\\]/g, ' ').trim().slice(0, 40);
    if (id) {
      const antes = s.espectadores.get(id);
      const desde = (antes && typeof antes === 'object' && antes.desde) || Date.now();
      s.espectadores.set(id, { nome: nome || (antes && antes.nome) || '', desde, ultimo: Date.now() });
    }
    return json(res, 200, presencaJson(s, id));
  }
  if (u.pathname === '/presenca' && req.method === 'GET') {
    const s = salaValida(u.searchParams.get('sala'), u.searchParams.get('senha'), false);
    if (!s) return recusar(res, u.searchParams.get('sala'), u.searchParams.get('senha'));
    return json(res, 200, presencaJson(s));
  }
  // v1.0.28 motorista define modo/selecionado (sala+senha).
  if (u.pathname === '/conversa' && req.method === 'POST') {
    const b = await lerBody(req);
    const s = salaValida(b.sala, b.senha, true);
    if (!s) return recusar(res, b.sala, b.senha);
    aplicarConversa(s, b.modo, b.selecionadoId, b.selecionadoNome,
      typeof b.automatico === 'boolean' ? b.automatico : false);
    if (b.automatico !== true && typeof b.vozRetorno === 'boolean')
      s.vozRetorno = b.vozRetorno;
    return json(res, 200, presencaJson(s));
  }
  // v4.4.26 REVOGAR LINK: so quem tem sala+senha atuais revoga.
  // Apaga a sala, fecha WebSockets, marca revogada (nunca recria)
  // e pede ao LiveKit para apagar a sala de video (derruba quem
  // ja estava assistindo). Sala ausente (expirou/servidor
  // reiniciou) tambem e marcada: o link antigo nao volta.
  if (u.pathname === '/revogar' && req.method === 'POST') {
    const b = await lerBody(req);
    const sala = typeof b.sala === 'string' ? b.sala.slice(0, 80) : '';
    const senha = typeof b.senha === 'string' ? b.senha.slice(0, 80) : '';
    if (!sala || senha.length < 6) {
      return json(res, 400, { erro: 'pedido_invalido' });
    }
    if (!tokenRateLimitOk(req, 'revogar|' + sala)) {
      res.setHeader('Retry-After', '60');
      return json(res, 429, { erro: 'muitas_tentativas' });
    }
    if (linkRevogado(sala, senha)) {
      return json(res, 200, { ok: true, revogado: true, jaEstava: true });
    }
    const existente = salas.get(sala);
    if (existente && existente.senha !== senha) {
      return json(res, 403, { erro: 'sala/senha inválida' });
    }
    if (existente) {
      for (const c of existente.clientes) { try { c.socket.end(); } catch(e){} }
      salas.delete(sala);
    }
    revogadas.set(sala, { senhaHash: hashSenha(senha), quando: Date.now() }); try{fs.rmSync(path.join(DIR_SEGMENTOS,hashSenha(sala).slice(0,24)),{recursive:true,force:true});}catch(e){} persistir();
    apagarSalaLiveKit(sala); // melhor esforco, nao bloqueia a resposta
    return json(res, 200, { ok: true, revogado: true });
  }
  if (u.pathname === '/encerrar' && req.method === 'POST') {
    const b = await lerBody(req);
    const s = salaValida(b.sala, b.senha, false);
    if (!s) return recusar(res, b.sala, b.senha);
    for (const c of s.clientes) { try { c.socket.end(); } catch(e){} }
    // v1.0.12: encerrar NAO apaga ultimos dados (familia continua
    // vendo ultima posicao/imagem com hora); so revogar apaga.
    // v1.0.32 desconectar COM SENHA: dashboard de TODOS mostra
    // DESCONECTADO + frase do administrador (nao "aguardando
    // voltar"). Queda sem senha nunca chama /encerrar: vira
    // OFFLINE aguardando reconexao automatica.
    if (b.motivo === 'desconectado_com_senha') {
      s.desconectadoEm = Date.now();
      s.conversa = { modo: 'privado', selecionadoId: '', selecionadoNome: '',
        atualizadoEm: Date.now(), automatico: true, pessoasAplicadas: 0,
        candidata: '', candidataDesde: 0 };
      s.vozRetorno = false; s.espectadores.clear();
      s.fraseAdministrador = String(b.fraseAdministrador || '')
        .replace(/[\r\n\t]/g, ' ').slice(0, 240);
    }
    s.expira = Date.now() + 30*24*3600*1000; persistir();
    return json(res, 200, { ok: true, encerrada: true, ultimosDadosMantidos: true,
      motorista: motoristaJson(s) });
  }
  // Sinalização WebRTC por long-polling: quem envia marca "de"
  // (motorista/familia); quem busca pede sinais do outro lado.
  if (u.pathname === '/sinal' && req.method === 'POST') {
    const b = await lerBody(req);
    const s = salaValida(b.sala, b.senha, true);
    if (!s) return recusar(res, b.sala, b.senha);
    s.sinais.push({ de: b.de, dados: b.dados, quando: Date.now() });
    if (s.sinais.length > 200) s.sinais.splice(0, s.sinais.length - 200);
    return json(res, 200, { ok: true });
  }
  if (u.pathname === '/sinal' && req.method === 'GET') {
    const s = salaValida(u.searchParams.get('sala'),
      u.searchParams.get('senha'), false);
    if (!s) return recusar(res, u.searchParams.get('sala'), u.searchParams.get('senha'));
    const para = u.searchParams.get('para');
    const desde = Number(u.searchParams.get('desde') || 0);
    const out = s.sinais.filter((x) => x.de !== para && x.quando > desde);
    return json(res, 200, { sinais: out, agora: Date.now() });
  }
  return json(res, 404, { erro: 'não encontrado' });
});

// WebSocket binario persistente: motorista -> familia, sem POST por quadro.
// Tipo 1=JPEG, 2=audio ADPCM. Video velho e descartado se a rede da
// familia estiver atrasada; audio tem prioridade.
function wsEnviar(socket, dados) {
  if (socket.destroyed) return false;
  const tam = dados.length; let cab;
  if (tam < 126) { cab = Buffer.alloc(2); cab[1] = tam; }
  else if (tam < 65536) { cab = Buffer.alloc(4); cab[1] = 126; cab.writeUInt16BE(tam, 2); }
  else { cab = Buffer.alloc(10); cab[1] = 127; cab.writeBigUInt64BE(BigInt(tam), 2); }
  cab[0] = 0x82;
  return socket.write(Buffer.concat([cab, dados]));
}
server.on('upgrade', (req, socket) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname !== '/ws') return socket.destroy();
  const papel = u.searchParams.get('papel');
  const sala = salaValida(u.searchParams.get('sala'), u.searchParams.get('senha'), papel === 'motorista');
  const chave = req.headers['sec-websocket-key'];
  if (!sala || !chave) return socket.destroy();
  const aceite = crypto.createHash('sha1').update(chave + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + aceite + '\r\n\r\n');
  socket.setNoDelay(true);
  if (sala.clientes.size >= 30) return socket.destroy();
  const cliente = { socket, papel }; sala.clientes.add(cliente);
  socket.setTimeout(120000,()=>{try{socket.destroy();}catch(e){}});
  if (papel === 'familia' && sala.quadro) {
    const pacote = Buffer.concat([Buffer.from([1]), sala.quadro]);
    wsEnviar(socket, pacote); // ultimo quadro na hora, sem tela preta esperando
  }
  let resto = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    resto = Buffer.concat([resto, chunk]);
    while (resto.length >= 2) {
      const opcode = resto[0] & 15; const mascarado = (resto[1] & 128) !== 0;
      let tam = resto[1] & 127; let pos = 2;
      if (tam === 126) { if (resto.length < 4) return; tam = resto.readUInt16BE(2); pos = 4; }
      else if (tam === 127) { if (resto.length < 10) return; tam = Number(resto.readBigUInt64BE(2)); pos = 10; }
      if (tam > 1048576) return socket.destroy(); // v1.0.45 frame max 1MB anti-DoS
      const mascara = mascarado ? resto.slice(pos, pos + 4) : null; if (mascarado) pos += 4;
      if (resto.length < pos + tam) return;
      const dados = Buffer.from(resto.slice(pos, pos + tam));
      if (mascara) for (let i = 0; i < dados.length; i++) dados[i] ^= mascara[i % 4];
      resto = resto.slice(pos + tam);
      if (opcode === 8) return socket.end();
      if (opcode === 9) { socket.write(Buffer.from([0x8a, 0])); continue; }
      if (papel === 'motorista') { sala.expira = Date.now() + 24*60*60*1000; sala.ultimaAtividadeMotorista = Date.now(); }
      if (opcode !== 2 || papel !== 'motorista' || !dados.length) continue;
      if (dados[0] === 1) { sala.quadro = dados.slice(1); sala.quadroEm = Date.now(); }
      for (const c of sala.clientes) {
        if (c.papel !== 'familia') continue;
        if (dados[0] === 1 && c.socket.writableLength > 262144) continue; // descarta video velho
        wsEnviar(c.socket, dados);
      }
    }
  });
  const sair = () => sala.clientes.delete(cliente);
  socket.on('close', sair); socket.on('error', sair);
});

carregarUltimos();
server.listen(PORT, () => console.log('Família ao vivo na porta ' + server.address().port));
