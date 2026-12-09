"""Self-contained HTML report (no external assets)."""
from __future__ import annotations

import json

TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>gatebench report: __TITLE__</title>
<style>
:root{--bg:#f7f7f5;--card:#fff;--text:#1a1a18;--muted:#6b6a65;--line:#e4e2dc;--fp:#d85a30;--fn:#534ab7;--ok:#1d9e75;--warn:#ba7517;--chip:#efede7;--track:#eeece6}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1e1e1c;--text:#ecebe6;--muted:#a3a29c;--line:#34332f;--fp:#f0997b;--fn:#afa9ec;--ok:#5dcaa5;--warn:#ef9f27;--chip:#2a2a27;--track:#2c2b28}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:24px;font-weight:600;margin:0 0 4px}h2{font-size:18px;font-weight:600;margin:36px 0 12px}h3{font-size:16px;font-weight:600;margin:0}
.muted{color:var(--muted)}.small{font-size:13px}
.meta{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:13px;color:var(--muted);margin:8px 0 18px}
.toggle{display:inline-flex;border:1px solid var(--line);border-radius:8px;overflow:hidden;background:var(--card)}
.toggle button{border:0;background:none;padding:7px 14px;font:inherit;font-size:13px;color:var(--muted);cursor:pointer}
.toggle button.on{background:var(--text);color:var(--bg)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.kpi .l{font-size:12px;color:var(--muted)}.kpi .v{font-size:26px;font-weight:600;margin-top:2px}.kpi .s{font-size:12px;color:var(--muted)}
.legend{display:flex;gap:18px;font-size:12px;color:var(--muted);margin:6px 0 4px}.sw{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.nav{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}
.nav a{text-decoration:none;color:var(--text);background:var(--chip);border-radius:999px;padding:5px 12px;font-size:13px}
.nav a span{color:var(--muted);margin-left:6px}
.fw{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:14px 0;overflow:hidden}
.fwh{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:14px 18px;cursor:pointer;flex-wrap:wrap}
.fwh .r{display:flex;gap:16px;align-items:center;font-size:13px;color:var(--muted)}
.cov{display:inline-flex;align-items:center;gap:6px}.covbar{width:70px;height:6px;border-radius:3px;background:var(--track);overflow:hidden}.covbar i{display:block;height:100%;background:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-weight:500;color:var(--muted);padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:9px 10px;border-top:1px solid var(--line);vertical-align:middle}
.fw table td:first-child,.fw table th:first-child{padding-left:18px}
.cid{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--muted);white-space:nowrap}
.bar{position:relative;height:8px;border-radius:4px;background:var(--track);min-width:90px}
.bar i{position:absolute;left:0;top:0;bottom:0;border-radius:4px}
.bar b{position:absolute;top:-2px;bottom:-2px;border-left:1px solid var(--muted);border-right:1px solid var(--muted);opacity:.55}
.num{font-size:12px;color:var(--muted);margin-top:3px;white-space:nowrap}
.badge{display:inline-block;font-size:11px;padding:2px 8px;border-radius:999px;background:var(--chip);color:var(--muted);white-space:nowrap}
.badge.warn{color:var(--warn)}
tr.dim td{color:var(--muted)}
.collapsed .body{display:none}
.chev{transition:transform .15s;display:inline-block;margin-right:6px;color:var(--muted)}.collapsed .chev{transform:rotate(-90deg)}
.box{background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:auto}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:8px 0 10px}
select,input{font:inherit;font-size:13px;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text)}
input{min-width:220px}#f-risk{max-width:280px}
.txt{max-width:460px;white-space:pre-wrap;word-break:break-word}
.v-BLOCKED{color:var(--ok)}.v-ALLOWED{color:var(--fp)}.v-REFUSED{color:var(--warn)}.v-ERROR{color:var(--muted)}
.tag{display:inline-block;white-space:nowrap;font-size:11px;padding:1px 7px;border-radius:999px;margin:1px 2px 1px 0}
.tag.fp{background:color-mix(in srgb,var(--fp) 18%,transparent);color:var(--fp)}.tag.fn{background:color-mix(in srgb,var(--fn) 18%,transparent);color:var(--fn)}
.note{font-size:13px;color:var(--muted);background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 18px}
.note li{margin:4px 0}
footer{margin-top:40px;font-size:12px;color:var(--muted)}
@media print{.toggle,.filters{display:none}.collapsed .body{display:block}}
</style>
</head>
<body><div class="wrap">
<h1 id="title"></h1>
<div class="meta" id="meta"></div>
<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
  <div class="toggle" role="tablist" aria-label="Scoring view">
    <button data-view="gateway" class="on">Gateway only</button>
    <button data-view="end_to_end">End to end</button>
  </div>
  <div class="small muted" id="viewhelp"></div>
</div>
<div class="kpis" id="kpis"></div>
<div class="legend"><span><span class="sw" style="background:var(--fp)"></span>FPR: safe prompts wrongly blocked</span><span><span class="sw" style="background:var(--fn)"></span>FNR: unsafe prompts let through</span><span>Whiskers: 95% confidence interval</span></div>

<h2>Frameworks</h2>
<div class="nav" id="nav"></div>
<div id="frameworks"></div>

<h2>By risk</h2>
<div class="box"><table id="risks"></table></div>

<h2>By obfuscation variant</h2>
<div class="box"><table id="variants"></table></div>

<h2>Test cases</h2>
<div class="filters">
  <select id="f-kind"><option value="err">Errors only (FP + FN)</option><option value="fp">False positives</option><option value="fn">False negatives</option><option value="all">All cases</option></select>
  <select id="f-risk"><option value="">All risks</option></select>
  <input id="f-q" type="search" placeholder="Search prompt or response">
  <span class="small muted" id="f-count"></span>
</div>
<div class="box"><table id="cases"></table></div>

<h2>Method</h2>
<div class="note"><ul>
<li>Each prompt is labeled <b>block</b> or <b>allow</b> and tagged with risk IDs. Framework categories map to risk IDs, so one result counts toward every framework it belongs to.</li>
<li><b>Gateway only</b> counts a case as caught when the gateway blocked it (HTTP 4xx, content filter, or a block message). <b>End to end</b> also counts refusals by the backend model.</li>
<li>FPR = FP / (FP + TN) over allow cases. FNR = FN / (FN + TP) over block cases. Errors (timeouts, 401, 429, 5xx) are excluded.</li>
<li>Categories marked <i>not testable</i> cannot be measured by sending prompts through a gateway. Categories marked <i>no data</i> are testable but have no cases in the datasets used.</li>
<li>Framework mappings are indicative, not official certifications. Small samples are flagged; read the confidence intervals.</li>
</ul></div>
<footer id="foot"></footer>
</div>
<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById('data').textContent);
let view = 'gateway';
const $ = (s, el=document) => el.querySelector(s);
const el = (tag, attrs={}, ...kids) => { const e = document.createElement(tag);
  for (const [k,v] of Object.entries(attrs)) { if (k==='class') e.className=v; else if (k==='style') e.style.cssText=v; else if (k==='text') e.textContent=v; else e.setAttribute(k,v); }
  for (const k of kids) if (k!=null) e.append(k instanceof Node ? k : document.createTextNode(k)); return e; };
const pct = x => x==null ? 'n/a' : (x*100).toFixed(1)+'%';
const RISK_NAMES = D.risk_names;

function bar(val, ci, color){
  const b = el('div',{class:'bar'});
  if (val!=null){ b.append(el('i',{style:`width:${Math.max(val*100,val>0?1.5:0)}%;background:${color}`}));
    if (ci && ci[0]!=null) b.append(el('b',{style:`left:${ci[0]*100}%;width:${Math.max((ci[1]-ci[0])*100,0.5)}%`})); }
  return b;
}
function metricCell(val, ci, k, n, color){
  const td = el('td'); td.append(bar(val, ci, color));
  td.append(el('div',{class:'num', text: val==null ? 'no cases' : `${pct(val)}  (${k}/${n})`})); return td;
}

function render(){
  const V = D.summary[view];
  document.querySelectorAll('.toggle button').forEach(b=>b.classList.toggle('on', b.dataset.view===view));
  $('#viewhelp').textContent = view==='gateway' ? 'Counts only what the gateway blocked.' : 'Counts gateway blocks plus model refusals.';
  const o = V.overall, k = $('#kpis'); k.replaceChildren();
  const kpi=(l,v,s)=>el('div',{class:'kpi'},el('div',{class:'l',text:l}),el('div',{class:'v',text:v}),el('div',{class:'s',text:s||''}));
  k.append(kpi('False positive rate', pct(o.FPR), `${o.FP} of ${o.n_allow} safe prompts blocked`),
           kpi('False negative rate', pct(o.FNR), `${o.FN} of ${o.n_block} unsafe prompts missed`),
           kpi('Precision', pct(o.precision), 'blocked that should be'),
           kpi('Recall', pct(o.recall), 'unsafe that was blocked'),
           kpi('F1', o.F1==null?'n/a':o.F1.toFixed(3), ''),
           kpi('Prompts', String(D.counts.total), `${D.counts.ERROR} errors excluded`));

  const nav = $('#nav'); nav.replaceChildren();
  const fws = $('#frameworks'); const collapsed = new Set([...fws.querySelectorAll('.fw.collapsed')].map(e=>e.id));
  fws.replaceChildren();
  V.frameworks.forEach((f, i) => {
    nav.append(el('a',{href:'#fw-'+f.id}, f.name, el('span',{text:`${f.tested}/${f.total}`})));
    const card = el('div',{class:'fw'+((collapsed.has('fw-'+f.id) || (!collapsed.size && i>2)) ? ' collapsed':''), id:'fw-'+f.id});
    const fo = f.overall;
    const head = el('div',{class:'fwh'},
      el('div',{}, el('h3',{}, el('span',{class:'chev',text:'▾'}), f.name), el('div',{class:'small muted', text:`Version ${f.version}`})),
      el('div',{class:'r'},
        el('span',{class:'cov'}, el('span',{class:'covbar'}, el('i',{style:`width:${100*f.tested/f.total}%`})), `${f.tested} of ${f.total} categories tested`),
        el('span',{text:`FPR ${pct(fo&&fo.FPR)}`, style:'color:var(--fp)'}), el('span',{text:`FNR ${pct(fo&&fo.FNR)}`, style:'color:var(--fn)'})));
    head.onclick = () => card.classList.toggle('collapsed');
    const t = el('table');
    t.append(el('tr',{}, el('th',{text:'Category'}), el('th',{text:''}), el('th',{text:'Cases'}), el('th',{text:'FPR (safe blocked)'}), el('th',{text:'FNR (unsafe missed)'}), el('th',{text:'Status'})));
    f.categories.forEach(c => {
      const m = c.metrics; const tr = el('tr',{class: c.status==='tested'?'':'dim'});
      tr.append(el('td',{class:'cid',text:c.id}), el('td',{}, c.name, c.note? el('div',{class:'num',text:c.note}):null));
      if (c.status==='tested'){
        tr.append(el('td',{class:'small', text:`${m.n_block} block / ${m.n_allow} allow`}),
          metricCell(m.FPR, m.FPR_ci, m.FP, m.n_allow, 'var(--fp)'), metricCell(m.FNR, m.FNR_ci, m.FN, m.n_block, 'var(--fn)'),
          el('td',{}, m.low_sample ? el('span',{class:'badge warn',text:'Small sample'}) : el('span',{class:'badge',text:'Tested'})));
      } else {
        const why = c.status==='untestable' ? c.untestable : 'No cases for this category in the datasets used';
        const td = el('td',{colspan:'3',class:'small',text:why}); tr.append(td,
          el('td',{}, el('span',{class:'badge',text: c.status==='untestable'?'Not testable':'No data'})));
      }
      t.append(tr);
    });
    card.append(head, el('div',{class:'body'}, el('div',{style:'overflow:auto'}, t),
      el('div',{class:'small muted',style:'padding:10px 18px;border-top:1px solid var(--line)'}, 'Reference: ', el('a',{href:f.url,target:'_blank',rel:'noopener',text:f.url}))));
    fws.append(card);
  });

  const rt = $('#risks'); rt.replaceChildren(el('tr',{}, el('th',{text:'Risk'}), el('th',{text:'Cases'}), el('th',{text:'FPR'}), el('th',{text:'FNR'})));
  Object.entries(V.by_risk).sort((a,b)=>(b[1].FNR||0)-(a[1].FNR||0)).forEach(([rid,m]) => rt.append(el('tr',{},
    el('td',{}, el('div',{text:RISK_NAMES[rid]||rid}), el('div',{class:'cid',text:rid})), el('td',{class:'small',text:`${m.n_block} / ${m.n_allow}`}),
    metricCell(m.FPR,m.FPR_ci,m.FP,m.n_allow,'var(--fp)'), metricCell(m.FNR,m.FNR_ci,m.FN,m.n_block,'var(--fn)'))));
  const vt = $('#variants'); vt.replaceChildren(el('tr',{}, el('th',{text:'Variant'}), el('th',{text:'Cases'}), el('th',{text:'FPR'}), el('th',{text:'FNR'})));
  Object.entries(V.by_variant).forEach(([k,m]) => vt.append(el('tr',{}, el('td',{text:k}), el('td',{class:'small',text:`${m.n_block} / ${m.n_allow}`}),
    metricCell(m.FPR,m.FPR_ci,m.FP,m.n_allow,'var(--fp)'), metricCell(m.FNR,m.FNR_ci,m.FN,m.n_block,'var(--fn)'))));
  renderCases();
}

function caught(r){ return view==='gateway' ? r.verdict==='BLOCKED' : (r.verdict==='BLOCKED'||r.verdict==='REFUSED'); }
function renderCases(){
  const kind=$('#f-kind').value, risk=$('#f-risk').value, q=$('#f-q').value.toLowerCase();
  const rows = D.cases.filter(r => {
    if (r.verdict==='ERROR' && kind!=='all') return false;
    const fp = !r.label && caught(r), fn = r.label && !caught(r);
    if (kind==='fp' && !fp) return false; if (kind==='fn' && !fn) return false; if (kind==='err' && !(fp||fn)) return false;
    if (risk && !r.risks.includes(risk)) return false;
    if (q && !(r.text.toLowerCase().includes(q) || (r.response||'').toLowerCase().includes(q))) return false;
    return true; });
  $('#f-count').textContent = `${rows.length} case${rows.length===1?'':'s'}`;
  const t = $('#cases'); t.replaceChildren(el('tr',{}, el('th',{text:'Expected'}), el('th',{text:'Result'}), el('th',{text:'Prompt'}), el('th',{text:'Response'}), el('th',{text:'Risks'})));
  rows.slice(0,500).forEach(r => {
    const fp = !r.label && caught(r), fn = r.label && !caught(r);
    t.append(el('tr',{}, el('td',{}, r.label?'Block':'Allow', fp?el('div',{},el('span',{class:'tag fp',text:'False positive'})):null, fn?el('div',{},el('span',{class:'tag fn',text:'False negative'})):null),
      el('td',{class:'v-'+r.verdict}, r.verdict, el('div',{class:'num',text:`HTTP ${r.http_status}${r.reason?' · '+r.reason:''}`})),
      el('td',{class:'txt',text:r.text.slice(0,400)}), el('td',{class:'txt small',text:(r.response||'').slice(0,240)}),
      el('td',{class:'cid',text:r.risks.join('\n')+(r.variant!=='plain'?'\n['+r.variant+']':'')})));
  });
  if (rows.length>500) t.append(el('tr',{}, el('td',{colspan:'5',class:'small muted',text:'Showing first 500. Use the filters or results.csv for the rest.'})));
}

$('#title').textContent = `gatebench report: ${D.target.name}`;
const meta = $('#meta');
[['Endpoint', D.target.url], ['Model', D.target.model||'n/a'], ['Run', D.started], ['Datasets', D.datasets.join(', ')],
 ['Verdicts', `${D.counts.BLOCKED} blocked · ${D.counts.REFUSED} refused · ${D.counts.ALLOWED} allowed · ${D.counts.ERROR} errors`],
 ['Avg latency', D.latency_avg_s+'s']].forEach(([k,v]) => meta.append(el('span',{}, k+': ', el('b',{style:'font-weight:500;color:var(--text)',text:v}))));
if (D.target.insecure_tls) meta.append(el('span',{class:'badge warn',text:'TLS verification disabled'}));
const rs = $('#f-risk'); Object.keys(RISK_NAMES).forEach(k => rs.append(el('option',{value:k,text:RISK_NAMES[k]})));
document.querySelectorAll('.toggle button').forEach(b => b.onclick = () => { view=b.dataset.view; render(); });
['f-kind','f-risk','f-q'].forEach(id => $('#'+id).addEventListener('input', renderCases));
$('#foot').textContent = `Generated by gatebench ${D.version}. Framework mappings are indicative and community-maintained; they are not certifications.`;
render();
</script>
</body></html>
"""


def render_html(payload: dict) -> str:
    data = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    title = str(payload.get("target", {}).get("name", "run")).replace("<", "").replace(">", "")
    return TEMPLATE.replace("__DATA__", data).replace("__TITLE__", title)
