// RIDE EUROPE – kleiner Server für Konten, Freunde und geteilte Fahrten
// Läuft als Cloudflare Worker. Alles unter /api/ beantwortet dieser Code, alles andere sind die Dateien der Seite.

const J = (data, status = 200) => new Response(JSON.stringify(data), {status, headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'}});
const bad = (msg, status = 400) => J({error: msg}, status);
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const now = () => Date.now();
const VIS = ['private', 'friends', 'all'];
const CODE_CH = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const code = n => { const r = crypto.getRandomValues(new Uint8Array(n)); return [...r].map(b => CODE_CH[b % CODE_CH.length]).join(''); };

let schemaOk = false;
async function schema(db){
  if (schemaOk) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, disp TEXT, pw TEXT, salt TEXT, rec TEXT, fcode TEXT UNIQUE, av TEXT, wkg REAL, share_rides TEXT DEFAULT 'friends', share_routes TEXT DEFAULT 'friends', created INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, uid TEXT NOT NULL, created INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS friends (a TEXT NOT NULL, b TEXT NOT NULL, created INTEGER, PRIMARY KEY (a, b))`),
    db.prepare(`CREATE TABLE IF NOT EXISTS routes (id TEXT PRIMARY KEY, name TEXT, km REAL, hm INTEGER, s_lat REAL, s_lon REAL, e_lat REAL, e_lon REAL, gpx TEXT, created INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS rides (id TEXT PRIMARY KEY, uid TEXT NOT NULL, route_id TEXT NOT NULL, t REAL, km REAL, w INTEGER, wkg REAL, s TEXT, vis TEXT, created INTEGER)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS rides_route ON rides(route_id)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS rides_uid ON rides(uid)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS routes_km ON routes(km)`)
  ]);
  schemaOk = true;
}

async function me(req, db){
  const h = req.headers.get('authorization') || ''; const t = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!t) return null;
  const s = await db.prepare('SELECT uid FROM sessions WHERE token = ?').bind(await sha(t)).first();
  if (!s) return null;
  return db.prepare('SELECT * FROM users WHERE id = ?').bind(s.uid).first();
}
const pub = u => ({id: u.id, name: u.name, disp: u.disp || u.name, av: u.av || null, wkg: u.wkg, fcode: u.fcode, shareRides: u.share_rides, shareRoutes: u.share_routes});
async function newSession(db, uid){ const t = rnd(32); await db.prepare('INSERT INTO sessions (token, uid, created) VALUES (?, ?, ?)').bind(await sha(t), uid, now()).run(); return t; }

// Strecke anhand von Start, Ziel und Länge wiederfinden (Namen sind bei jedem anders)
async function findRoute(db, g){
  const d = 0.0015, dk = Math.max(0.2, g.km*0.01);
  return db.prepare(`SELECT * FROM routes WHERE km BETWEEN ? AND ? AND ABS(s_lat - ?) < ? AND ABS(s_lon - ?) < ? AND ABS(e_lat - ?) < ? AND ABS(e_lon - ?) < ? LIMIT 1`)
    .bind(g.km - dk, g.km + dk, g.s[1], d, g.s[0], d*1.5, g.e[1], d, g.e[0], d*1.5).first();
}
const geo = b => { const s = b.start, e = b.end, km = +b.km; if (!Array.isArray(s) || !Array.isArray(e) || !(km > 0)) return null; return {s: [+s[0], +s[1]], e: [+e[0], +e[1]], km}; };

export default {
  async fetch(req, env){
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    if (!env.DB) return bad('Die Datenbank ist noch nicht verbunden.', 503);
    const db = env.DB; await schema(db);
    const p = url.pathname.slice(5).split('/').filter(Boolean), m = req.method;
    let body = {}; if (m === 'POST' || m === 'PUT' || m === 'PATCH'){ try { body = await req.json(); } catch(e){ return bad('Ungültige Anfrage'); } }
    try {
      // ---- Konto
      if (p[0] === 'register' && m === 'POST'){
        const name = String(body.name || '').trim().slice(0, 30), key = String(body.key || '');
        if (name.length < 3) return bad('Der Name braucht mindestens 3 Zeichen.');
        if (key.length < 32) return bad('Passwort fehlt.');
        if (await db.prepare('SELECT 1 FROM users WHERE name = ?').bind(name).first()) return bad('Diesen Namen gibt es schon. Bitte einen anderen wählen.', 409);
        const id = rnd(8), salt = rnd(16), rec = code(4) + '-' + code(4) + '-' + code(4);
        let fc = code(6); while (await db.prepare('SELECT 1 FROM users WHERE fcode = ?').bind(fc).first()) fc = code(6);
        await db.prepare('INSERT INTO users (id, name, disp, pw, salt, rec, fcode, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
          .bind(id, name, name, await sha(salt + key), salt, await sha(salt + rec.replace(/-/g, '')), fc, now()).run();
        const u = await db.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
        return J({token: await newSession(db, id), user: pub(u), recovery: rec});
      }
      if (p[0] === 'login' && m === 'POST'){
        const u = await db.prepare('SELECT * FROM users WHERE name = ?').bind(String(body.name || '').trim()).first();
        if (!u || u.pw !== await sha(u.salt + String(body.key || ''))) return bad('Name oder Passwort stimmt nicht.', 401);
        return J({token: await newSession(db, u.id), user: pub(u)});
      }
      if (p[0] === 'recover' && m === 'POST'){
        const u = await db.prepare('SELECT * FROM users WHERE name = ?').bind(String(body.name || '').trim()).first();
        const rc = String(body.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
        if (!u || u.rec !== await sha(u.salt + rc)) return bad('Name oder Wiederherstellungscode stimmt nicht.', 401);
        if (String(body.key || '').length < 32) return bad('Neues Passwort fehlt.');
        await db.prepare('UPDATE users SET pw = ? WHERE id = ?').bind(await sha(u.salt + body.key), u.id).run();
        await db.prepare('DELETE FROM sessions WHERE uid = ?').bind(u.id).run();
        return J({token: await newSession(db, u.id), user: pub(u)});
      }
      const u = await me(req, db);
      if (!u) return bad('Bitte anmelden.', 401);
      if (p[0] === 'logout' && m === 'POST'){ const t = (req.headers.get('authorization') || '').slice(7); await db.prepare('DELETE FROM sessions WHERE token = ?').bind(await sha(t)).run(); return J({ok: true}); }
      if (p[0] === 'me'){
        if (m === 'GET') return J({user: pub(u)});
        if (m === 'PUT'){
          const disp = body.disp != null ? String(body.disp).trim().slice(0, 30) || u.name : u.disp;
          const av = body.av === null ? null : (typeof body.av === 'string' && body.av.startsWith('data:image/') && body.av.length < 60000 ? body.av : u.av);
          const wkg = body.wkg != null && isFinite(+body.wkg) ? Math.round(+body.wkg*100)/100 : u.wkg;
          const sr = VIS.includes(body.shareRides) ? body.shareRides : u.share_rides, so = VIS.includes(body.shareRoutes) ? body.shareRoutes : u.share_routes;
          await db.prepare('UPDATE users SET disp = ?, av = ?, wkg = ?, share_rides = ?, share_routes = ? WHERE id = ?').bind(disp, av, wkg, sr, so, u.id).run();
          return J({user: pub(await db.prepare('SELECT * FROM users WHERE id = ?').bind(u.id).first())});
        }
        if (m === 'DELETE'){
          await db.batch([db.prepare('DELETE FROM rides WHERE uid = ?').bind(u.id), db.prepare('DELETE FROM friends WHERE a = ? OR b = ?').bind(u.id, u.id),
            db.prepare('DELETE FROM sessions WHERE uid = ?').bind(u.id), db.prepare('DELETE FROM users WHERE id = ?').bind(u.id)]);
          return J({ok: true});
        }
      }
      // ---- Freunde (über Freundescode, beidseitig)
      if (p[0] === 'friends'){
        if (m === 'GET'){
          const r = await db.prepare(`SELECT u.id, u.disp, u.name, u.av, u.wkg, u.share_routes FROM friends f JOIN users u ON u.id = f.b WHERE f.a = ? ORDER BY u.disp`).bind(u.id).all();
          return J({friends: r.results.map(x => ({id: x.id, disp: x.disp || x.name, av: x.av, wkg: x.wkg, routes: x.share_routes !== 'private'}))});
        }
        if (m === 'POST'){
          const f = await db.prepare('SELECT * FROM users WHERE fcode = ?').bind(String(body.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '')).first();
          if (!f) return bad('Diesen Freundescode gibt es nicht.', 404);
          if (f.id === u.id) return bad('Das ist dein eigener Code.');
          await db.batch([db.prepare('INSERT OR IGNORE INTO friends (a, b, created) VALUES (?, ?, ?)').bind(u.id, f.id, now()), db.prepare('INSERT OR IGNORE INTO friends (a, b, created) VALUES (?, ?, ?)').bind(f.id, u.id, now())]);
          return J({friend: {id: f.id, disp: f.disp || f.name}});
        }
        if (m === 'DELETE' && p[1]){ await db.batch([db.prepare('DELETE FROM friends WHERE a = ? AND b = ?').bind(u.id, p[1]), db.prepare('DELETE FROM friends WHERE a = ? AND b = ?').bind(p[1], u.id)]); return J({ok: true}); }
      }
      // ---- Strecken, die jemand gefahren ist (wenn er sie freigibt)
      if (p[0] === 'users' && p[1] && p[2] === 'routes' && m === 'GET'){
        const o = await db.prepare('SELECT * FROM users WHERE id = ?').bind(p[1]).first(); if (!o) return bad('Unbekannt', 404);
        const fr = await db.prepare('SELECT 1 FROM friends WHERE a = ? AND b = ?').bind(u.id, o.id).first();
        if (!(o.share_routes === 'all' || (o.share_routes === 'friends' && fr) || o.id === u.id)) return J({routes: [], hidden: true});
        const r = await db.prepare(`SELECT rt.id, rt.name, rt.km, rt.hm, rt.gpx IS NOT NULL AS hasGpx, MAX(rd.created) AS last, COUNT(*) AS n FROM rides rd JOIN routes rt ON rt.id = rd.route_id WHERE rd.uid = ? GROUP BY rt.id ORDER BY last DESC LIMIT 100`).bind(o.id).all();
        return J({routes: r.results});
      }
      if (p[0] === 'routes' && p[1] && p[2] === 'gpx' && m === 'GET'){
        const r = await db.prepare('SELECT name, gpx FROM routes WHERE id = ?').bind(p[1]).first();
        if (!r || !r.gpx) return bad('Für diese Strecke gibt es keine GPX-Datei.', 404);
        return J({name: r.name, gpx: r.gpx});
      }
      // ---- Fahrten
      if (p[0] === 'rides'){
        if (m === 'POST'){
          const g = geo(body); if (!g) return bad('Strecke fehlt.');
          const s = Array.isArray(body.s) ? body.s.slice(0, 20000).map(Number) : [];
          if (!(+body.t > 0) || s.length < 2) return bad('Fahrt unvollständig.');
          let rt = await findRoute(db, g);
          const gpx = typeof body.gpx === 'string' && body.gpx.length < 1500000 && u.share_routes !== 'private' ? body.gpx : null;
          if (!rt){ const id = rnd(8); await db.prepare('INSERT INTO routes (id, name, km, hm, s_lat, s_lon, e_lat, e_lon, gpx, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
              .bind(id, String(body.name || 'Strecke').slice(0, 80), g.km, Math.round(+body.hm || 0), g.s[1], g.s[0], g.e[1], g.e[0], gpx, now()).run(); rt = {id}; }
          else if (gpx && !rt.gpx) await db.prepare('UPDATE routes SET gpx = ? WHERE id = ?').bind(gpx, rt.id).run();
          const vis = VIS.includes(body.vis) ? body.vis : u.share_rides, id = rnd(8);
          await db.prepare('INSERT INTO rides (id, uid, route_id, t, km, w, wkg, s, vis, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
            .bind(id, u.id, rt.id, +body.t, g.km, Math.round(+body.w || 0), +body.wkg || null, JSON.stringify(s), vis, now()).run();
          if (+body.wkg > 0) await db.prepare('UPDATE users SET wkg = ? WHERE id = ?').bind(Math.round(+body.wkg*100)/100, u.id).run();
          return J({id, route: rt.id, vis});
        }
        if (m === 'GET' && p[1] === 'mine'){
          const r = await db.prepare(`SELECT rd.id, rd.t, rd.km, rd.w, rd.wkg, rd.vis, rd.created, rt.name FROM rides rd JOIN routes rt ON rt.id = rd.route_id WHERE rd.uid = ? ORDER BY rd.created DESC LIMIT 200`).bind(u.id).all();
          return J({rides: r.results});
        }
        if (m === 'GET'){ // Gegner auf einer Strecke: scope=friends|all
          const g = {s: [+url.searchParams.get('slon'), +url.searchParams.get('slat')], e: [+url.searchParams.get('elon'), +url.searchParams.get('elat')], km: +url.searchParams.get('km')};
          const rt = await findRoute(db, g); if (!rt) return J({route: null, rides: []});
          const scope = url.searchParams.get('scope') === 'all' ? 'all' : 'friends', sort = url.searchParams.get('sort') || 'near', n = Math.min(30, Math.max(1, +url.searchParams.get('n') || 10)), wkg = +url.searchParams.get('wkg') || u.wkg || 3;
          const since = sort === 'recent' ? now() - 30*864e5 : 0;
          const q = scope === 'friends'
            ? db.prepare(`SELECT rd.*, us.disp, us.name, us.av FROM rides rd JOIN users us ON us.id = rd.uid JOIN friends f ON f.b = rd.uid AND f.a = ? WHERE rd.route_id = ? AND rd.vis IN ('friends','all') AND rd.created >= ? ORDER BY rd.t ASC LIMIT 400`).bind(u.id, rt.id, since)
            : db.prepare(`SELECT rd.*, us.disp, us.name, us.av FROM rides rd JOIN users us ON us.id = rd.uid WHERE rd.route_id = ? AND rd.vis = 'all' AND rd.uid != ? AND rd.created >= ? ORDER BY rd.t ASC LIMIT 400`).bind(rt.id, u.id, since);
          let list = (await q.all()).results;
          const best = new Map(); for (const x of list) if (!best.has(x.uid) || x.t < best.get(x.uid).t) best.set(x.uid, x); // pro Person die beste Fahrt
          list = [...best.values()];
          if (sort === 'near') list.sort((a, b) => Math.abs((a.wkg || 3) - wkg) - Math.abs((b.wkg || 3) - wkg)); else if (sort === 'recent') list.sort((a, b) => b.created - a.created); else list.sort((a, b) => a.t - b.t);
          return J({route: rt.id, rides: list.slice(0, n).map(x => ({id: x.id, uid: x.uid, disp: x.disp || x.name, av: x.av, wkg: x.wkg, t: x.t, w: x.w, s: JSON.parse(x.s), created: x.created}))});
        }
        if (m === 'PATCH' && p[1]){ if (!VIS.includes(body.vis)) return bad('Ungültig'); await db.prepare('UPDATE rides SET vis = ? WHERE id = ? AND uid = ?').bind(body.vis, p[1], u.id).run(); return J({ok: true}); }
        if (m === 'DELETE' && p[1]){ await db.prepare('DELETE FROM rides WHERE id = ? AND uid = ?').bind(p[1], u.id).run(); return J({ok: true}); }
      }
      return bad('Unbekannte Anfrage', 404);
    } catch(e){ return bad('Serverfehler: ' + (e && e.message || e), 500); }
  }
};
