//! The built-in web dashboard, served by the apiserver at `/`. It's a single
//! self-contained page (no external assets, no build step) that polls the same
//! REST API the CLI uses — so it works anywhere the API does, same-origin, with no
//! CORS. Deliberately dependency-free: the HTML is embedded in the binary.

use axum::response::Html;

pub async fn index() -> Html<&'static str> {
    Html(PAGE)
}

const PAGE: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>fleet</title>
<style>
  :root {
    --bg: #f6f7f9; --panel: #fff; --ink: #1a1d21; --muted: #6b7280;
    --line: #e5e7eb; --accent: #2563eb; --ok: #16a34a; --warn: #d97706; --bad: #dc2626;
  }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0d1117; --panel:#161b22; --ink:#e6edf3; --muted:#8b949e;
            --line:#30363d; --accent:#58a6ff; --ok:#3fb950; --warn:#d29922; --bad:#f85149; }
  }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--ink);
         font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  header { display:flex; align-items:baseline; gap:14px; padding:18px 24px;
           border-bottom:1px solid var(--line); position:sticky; top:0; background:var(--bg); }
  header h1 { margin:0; font-size:20px; letter-spacing:.5px; }
  header h1 b { color:var(--accent); }
  .sub { color:var(--muted); font-size:13px; }
  #pulse { margin-left:auto; color:var(--muted); font-size:12px; }
  main { padding:20px 24px; max-width:1100px; margin:0 auto; display:grid; gap:20px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:12px; }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
  .card .n { font-size:26px; font-weight:600; }
  .card .l { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.4px; }
  section { background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:hidden; }
  section h2 { margin:0; padding:12px 16px; font-size:13px; text-transform:uppercase;
               letter-spacing:.5px; color:var(--muted); border-bottom:1px solid var(--line); }
  table { width:100%; border-collapse:collapse; }
  th,td { text-align:left; padding:9px 16px; border-bottom:1px solid var(--line); font-size:13px; }
  th { color:var(--muted); font-weight:500; font-size:11px; text-transform:uppercase; letter-spacing:.4px; }
  tr:last-child td { border-bottom:none; }
  td.mono, .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
  .pill { display:inline-block; padding:1px 8px; border-radius:999px; font-size:12px; font-weight:600; }
  .ok { color:var(--ok); } .warn { color:var(--warn); } .bad { color:var(--bad); }
  .empty { padding:16px; color:var(--muted); font-size:13px; }
  .dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; vertical-align:middle; }
</style>
</head>
<body>
<header>
  <h1><b>fleet</b></h1>
  <span class="sub">darwin sandbox orchestrator</span>
  <span id="pulse">connecting…</span>
</header>
<main>
  <div class="cards" id="cards"></div>
  <section><h2>Apps</h2><div id="apps"></div></section>
  <section><h2>Nodes</h2><div id="nodes"></div></section>
  <section><h2>Services</h2><div id="services"></div></section>
  <section><h2>Events</h2><div id="events"></div></section>
</main>
<script>
let asked = false;
const tok = () => localStorage.getItem('fleet_token') || '';
const api = p => fetch('/api/v1/'+p, tok() ? {headers:{Authorization:'Bearer '+tok()}} : {})
  .then(r => {
    if (r.status === 401) {
      if (!asked) { asked = true; const t = prompt('fleet API token'); if (t) { localStorage.setItem('fleet_token', t); asked = false; } }
      return {items:[]};
    }
    return r.ok ? r.json() : {items:[]};
  }).then(j=>j.items||[]).catch(()=>[]);
const esc = s => String(s??'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
const age = o => {
  const t = +(o.metadata?.creationTimestamp||0); if(!t) return '';
  let d = Math.max(0, Math.floor(Date.now()/1000 - t));
  if(d<60) return d+'s'; if(d<3600) return Math.floor(d/60)+'m';
  if(d<86400) return Math.floor(d/3600)+'h'; return Math.floor(d/86400)+'d';
};
const tbl = (cols, rows) => rows.length
  ? `<table><thead><tr>${cols.map(c=>`<th>${c}</th>`).join('')}</tr></thead>`
    + `<tbody>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`
  : `<div class="empty">none</div>`;

async function refresh() {
  try {
    const [apps,nodes,services,events] = await Promise.all(
      ['apps','nodes','services','events'].map(api));
    document.getElementById('pulse').innerHTML =
      `<span class="dot" style="background:var(--ok)"></span>live · ${new Date().toLocaleTimeString()}`;

    const liveNodes = nodes.filter(n=>n.status?.ready).length;
    const sandboxes = nodes.reduce((s,n)=>s+(+(n.status?.sandbox_count||0)),0);
    document.getElementById('cards').innerHTML = [
      ['Apps', apps.length], ['Nodes', `${liveNodes}/${nodes.length}`],
      ['Sandboxes', sandboxes], ['Services', services.length],
    ].map(([l,n])=>`<div class="card"><div class="n">${n}</div><div class="l">${l}</div></div>`).join('');

    document.getElementById('apps').innerHTML = tbl(['Name','Ready','Image','Age'],
      apps.map(a=>{
        const want=+(a.spec?.replicas||0), have=+(a.status?.readyReplicas||0);
        const cls = have>=want&&want>0?'ok':have>0?'warn':'bad';
        return [esc(a.metadata?.name), `<span class="pill ${cls}">${have}/${want}</span>`,
                `<span class="mono">${esc(a.spec?.image)}</span>`, age(a)];
      }));

    document.getElementById('nodes').innerHTML = tbl(['Name','Status','Sandboxes','Address'],
      nodes.map(n=>{
        const ready = n.status?.ready;
        return [esc(n.metadata?.name),
          `<span class="${ready?'ok':'bad'}"><span class="dot" style="background:${ready?'var(--ok)':'var(--bad)'}"></span>${ready?'Ready':'NotReady'}</span>`,
          n.status?.sandbox_count||0, `<span class="mono">${esc(n.status?.address||'')}</span>`];
      }));

    document.getElementById('services').innerHTML = tbl(['Name','Ports','Endpoints'],
      services.map(s=>[esc(s.metadata?.name),
        `<span class="mono">${esc((s.spec?.ports||[]).join(','))}</span>`,
        (s.status?.endpoints||[]).length]));

    const evs = events.slice().sort((a,b)=>(a.metadata?.creationTimestamp||0)-(b.metadata?.creationTimestamp||0)).slice(-12).reverse();
    document.getElementById('events').innerHTML = tbl(['Age','Reason','Object','Message'],
      evs.map(e=>{
        const io=e.spec?.involvedObject||{}, warn=e.spec?.type==='Warning';
        return [age(e), `<span class="${warn?'warn':''}">${esc(e.spec?.reason)}</span>`,
          `<span class="mono">${esc(io.kind)}/${esc(io.name)}</span>`, esc(e.spec?.message)];
      }));
  } catch(err) {
    document.getElementById('pulse').innerHTML =
      `<span class="dot" style="background:var(--bad)"></span>disconnected`;
  }
}
refresh(); setInterval(refresh, 2000);
</script>
</body>
</html>"##;
