"""dashboard/page.py — the Mission Control page, served by aobh.dashboard.server.

One self-contained HTML document (no external assets, no build step). It polls
``GET /state`` every 2 s and renders every subsystem the agent actually has;
each panel carries a chip naming its state source. When the page is opened
standalone (no server) it falls back to an embedded sample snapshot labelled
DEMO, so the layout stays reviewable without a running engine.
"""

PAGE_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AOBH — Mission Control</title>
<script nonce="__NONCE__">var BOOT = __BOOTSTRAP__;</script>
<style>
  :root{
    --bg:#0a0e14; --panel:#10161f; --panel2:#0d131b; --line:#1c2531;
    --txt:#d5dde8; --dim:#7d8a9c; --faint:#55637a;
    --cyan:#38bdf8; --ok:#34d399; --warn:#fbbf24; --bad:#f87171; --violet:#a78bfa;
    --mono:ui-monospace,'SF Mono','Cascadia Mono',Menlo,Consolas,monospace;
  }
  *{box-sizing:border-box}
  body{background:var(--bg);color:var(--txt);margin:0;
    font:clamp(13px,1.02vw + 8px,15px)/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}
  .wrap{max-width:1500px;margin:0 auto;padding:clamp(10px,1.6vw,22px)}
  header{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:10px 14px;
    background:var(--panel);border:1px solid var(--line);border-radius:10px}
  header h1{font-size:clamp(15px,1.6vw,19px);margin:0;letter-spacing:.4px}
  header h1 b{color:var(--cyan)}
  .chip{font:600 11px/1.4 var(--mono);letter-spacing:.3px;padding:4px 9px;border-radius:999px;
    border:1px solid var(--line);color:var(--dim);white-space:nowrap;display:inline-block}
  .chip.ok{color:var(--ok)} .chip.bad{color:var(--bad)} .chip.warn{color:var(--warn)}
  .chip.cy{color:var(--cyan)} .chip.vi{color:var(--violet)}
  .chip.off{opacity:.45}
  #right{margin-left:auto;display:flex;gap:8px;align-items:center}
  button{font:600 12px/1 system-ui;padding:7px 12px;border-radius:8px;cursor:pointer;
    background:#16202c;color:var(--txt);border:1px solid var(--line)}
  button:hover{border-color:var(--cyan);color:var(--cyan)}
  button.act{background:#0e2a22;color:var(--ok)} button.act:hover{border-color:#2a8a6c;color:#7cf0c4}
  button.no{background:#2a1512;color:var(--bad)} button.no:hover{border-color:#8a3730;color:#fca5a5}
  button[disabled]{opacity:.4;cursor:default}
  .grid{display:grid;grid-template-columns:290px minmax(0,1fr) 330px;gap:14px;margin-top:14px}
  .col{display:flex;flex-direction:column;gap:14px;min-width:0}
  @media (max-width:1120px){.grid{grid-template-columns:1fr 1fr}.col-c{grid-column:1/-1;order:-1}}
  @media (max-width:640px){.grid{grid-template-columns:1fr}}
  section{background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
  section h2{font-size:11.5px;font-weight:700;letter-spacing:1.1px;text-transform:uppercase;color:var(--dim);
    margin:0;padding:9px 12px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:8px}
  section h2 .src{margin-left:auto;font:500 10px/1 var(--mono);color:var(--faint);background:var(--panel2);
    border:1px solid var(--line);border-radius:6px;padding:4px 7px;letter-spacing:0;text-transform:none}
  .bd{padding:11px 12px} .bd.tight{padding:6px 10px}
  .empty{color:var(--faint);font-size:12px;padding:8px 2px}
  .kv{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;font-size:12.5px;margin:0}
  .kv dt{color:var(--faint);white-space:nowrap} .kv dd{margin:0;min-width:0;overflow-wrap:anywhere}
  .mono{font-family:var(--mono);font-size:11.5px}
  .phase{display:flex;gap:4px;margin-top:10px}
  .phase span{flex:1;text-align:center;font:600 10px/1 var(--mono);padding:6px 2px;border-radius:6px;
    color:var(--faint);background:var(--panel2);border:1px solid var(--line)}
  .phase span.on{color:#06121c;background:var(--cyan);border-color:var(--cyan)}
  .phase span.done{color:var(--ok);border-color:#1d5c48}
  .gauge{margin:9px 0 0}
  .gauge .row{display:flex;justify-content:space-between;font-size:12px;color:var(--dim)}
  .gauge .row b{color:var(--txt);font-family:var(--mono);font-weight:600}
  .bar{height:8px;border-radius:5px;background:var(--panel2);border:1px solid var(--line);margin-top:5px;overflow:hidden}
  .bar i{display:block;height:100%;border-radius:4px;background:var(--cyan);transition:width .8s}
  .bar i.warn{background:var(--warn)} .bar i.bad{background:var(--bad)}
  .tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:8px}
  .tile{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:9px 10px}
  .tile .n{font:700 clamp(15px,1.5vw,20px)/1.1 var(--mono)}
  .tile .n.cy{color:var(--cyan)} .tile .n.bad{color:var(--bad)} .tile .n.warn{color:var(--warn)}
  .tile .k{font-size:10.5px;color:var(--dim);margin-top:3px;letter-spacing:.3px}
  svg.spark{display:block;width:100%;height:44px;margin-top:10px}
  .feed{font:11.5px/1.8 var(--mono);max-height:250px;overflow-y:auto;overflow-x:auto;margin:0;padding:6px 12px;list-style:none}
  .feed li{white-space:nowrap;color:var(--dim)}
  .feed li b{color:var(--txt);font-weight:600}
  .feed .t{color:var(--faint)} .feed .ok{color:var(--ok)} .feed .bad{color:var(--bad)}
  .feed .warn{color:var(--warn)} .feed .cy{color:var(--cyan)} .feed .vi{color:var(--violet)}
  .find{display:flex;gap:10px;align-items:flex-start;padding:9px 12px;border-top:1px solid var(--line)}
  .find:first-child{border-top:0}
  .sev{flex:none;font:700 10px/1 var(--mono);letter-spacing:.6px;padding:5px 8px;border-radius:6px;margin-top:2px;text-transform:uppercase}
  .sev.critical,.sev.high{background:#2a1215;color:var(--bad)}
  .sev.medium{background:#2a2312;color:var(--warn)}
  .sev.low{background:#12202a;color:var(--cyan)}
  .sev.info,.sev.unrated{background:#161c26;color:var(--dim)}
  .find .body{min-width:0}
  .find .title{font-weight:600;font-size:12.5px}
  .find .where{font:11px/1.5 var(--mono);color:var(--faint);overflow-wrap:anywhere}
  .appr{padding:10px 12px;border-top:1px solid var(--line)}
  .appr:first-child{border-top:0}
  .appr .what{font-size:12.5px;font-weight:600;overflow-wrap:anywhere}
  .appr .why{font:11px/1.5 var(--mono);color:var(--dim);margin:2px 0 8px;overflow-wrap:anywhere}
  .appr .acts{display:flex;gap:8px}
  .appr.done{opacity:.55}
  .verdict{font:600 11px/1 var(--mono)} .v-ok{color:var(--ok)} .v-no{color:var(--bad)}
  .row2{display:flex;gap:8px;align-items:center;padding:6px 0;border-top:1px dashed var(--line);font:11.5px var(--mono);min-width:0}
  .row2:first-of-type{border-top:0}
  .row2 .id{color:var(--violet)} .row2 .proto{color:var(--cyan);flex:none;width:40px}
  .row2 .ago{margin-left:auto;color:var(--faint);flex:none}
  .row2 .main{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
  .st{font:600 9.5px/1 var(--mono);padding:3px 7px;border-radius:5px;margin-right:8px;text-transform:uppercase}
  .st.proposed,.st.new{background:#14324a;color:var(--cyan)}
  .st.in_testing,.st.triage{background:#2a2312;color:var(--warn)}
  .st.confirmed,.st.done,.st.approved{background:#0e2a22;color:var(--ok)}
  .cov{display:flex;align-items:center;gap:8px;padding:6px 0;font-size:12px}
  .cov .h{font-family:var(--mono);font-size:11px;flex:none;width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .cov .bar{flex:1;margin-top:0} .cov .p{font:600 11px var(--mono);color:var(--dim);width:38px;text-align:right;flex:none}
  .tools{font-size:12px}
  .tg{display:flex;gap:8px;align-items:baseline;padding:4px 0;border-top:1px dashed var(--line)}
  .tg:first-of-type{border-top:0}
  .tg .g{color:var(--cyan);font:600 11px var(--mono);flex:none;width:110px}
  .tg .n{color:var(--dim);font:11px var(--mono)}
  footer{margin-top:16px;padding:11px 14px;background:var(--panel2);border:1px solid var(--line);border-radius:10px;
    font-size:11px;color:var(--dim)}
  footer b{color:var(--txt)} footer code{font:10.5px var(--mono);color:var(--cyan)}
  .degraded{color:var(--warn);font:10.5px/1.6 var(--mono)}
  /* ---- app shell: sidebar + views ---- */
  .shell{display:flex;gap:14px;align-items:flex-start}
  nav.side{flex:none;width:190px;position:sticky;top:14px;display:flex;flex-direction:column;gap:4px;
    background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px}
  nav.side .brand{font:700 13px/1 var(--mono);color:var(--cyan);letter-spacing:.6px;padding:2px 8px 10px}
  nav.side button{display:flex;gap:8px;align-items:center;width:100%;text-align:left;background:none;
    border:0;border-radius:8px;padding:8px 10px;font:600 12.5px/1 system-ui;color:var(--dim);cursor:pointer}
  nav.side button:hover{background:var(--panel2);color:var(--txt)}
  nav.side button.on{background:#122031;color:var(--cyan)}
  nav.side button .dot{width:7px;height:7px;border-radius:50%;background:var(--line);flex:none}
  nav.side button .dot.ok{background:var(--ok)} nav.side button .dot.bad{background:var(--bad)}
  @media (max-width:900px){.shell{flex-wrap:wrap}nav.side{position:static;width:100%;flex-direction:row;flex-wrap:wrap}
    nav.side .brand{width:100%} nav.side button{width:auto}
    main{flex:1 1 100%;min-width:0}}
  .view{display:none} .view.on{display:block}
  /* ---- terminal view ---- */
  .termbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:9px 12px;border-bottom:1px solid var(--line)}
  .termbar label{font-size:11px;color:var(--dim)}
  .termbar select,.termbar input{background:#0b111a;color:var(--txt);border:1px solid var(--line);
    border-radius:7px;padding:6px 8px;font:12px var(--mono)}
  .termbar input{min-width:220px}
  #termTabs{display:flex;gap:6px;flex-wrap:wrap;padding:8px 12px 0}
  .tab{display:flex;gap:7px;align-items:center;background:var(--panel2);border:1px solid var(--line);
    border-radius:8px 8px 0 0;padding:7px 10px;font:600 11.5px var(--mono);color:var(--dim);cursor:pointer}
  .tab.on{color:var(--cyan);border-color:var(--cyan);background:#0e1a28}
  .tab .st{width:8px;height:8px;border-radius:50%;background:var(--warn)}
  .tab .st.ok{background:var(--ok)} .tab .st.bad{background:var(--bad)}
  .tab .x{color:var(--faint);cursor:pointer;padding:0 2px} .tab .x:hover{color:var(--bad)}
  #termHost{background:#070b10;border:1px solid var(--line);border-top:0;border-radius:0 0 10px 10px;
    padding:6px;min-height:420px}
  #termHost .xterm{padding:4px}
  section.fs{position:fixed;inset:0;z-index:99;border-radius:0;background:var(--bg)}
  section.fs #termHost{border:0;height:calc(100vh - 46px)}
  .termnote{font:11px/1.6 var(--mono);color:var(--faint);padding:6px 12px}
  /* ---- agent console ---- */
  .conbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 12px;border-bottom:1px solid var(--line)}
  .conbar input{background:#0b111a;color:var(--txt);border:1px solid var(--line);border-radius:7px;
    padding:6px 8px;font:12px var(--mono);flex:1;min-width:160px}
  #consoleFeed{max-height:420px}
  /* ---- misc view bits ---- */
  .vhead{margin:2px 0 0}
  .wide .find{padding:11px 14px}
  .settings .kv dd{overflow-wrap:anywhere}
</style>
</head>
<body>
<div class="wrap">
  <div class="shell">
  <nav class="side" id="sideNav">
    <div class="brand">AOBH CONTROL</div>
    <button data-view="dashboard" class="on"><span class="dot ok"></span>Dashboard</button>
    <button data-view="hunter"><span class="dot" id="dotHunter"></span>Autonomous Hunter</button>
    <button data-view="recon"><span class="dot"></span>Recon</button>
    <button data-view="findings"><span class="dot" id="dotFindings"></span>Findings</button>
    <button data-view="providers"><span class="dot"></span>LLM Providers</button>
    <button data-view="console"><span class="dot" id="dotConsole"></span>Agent Console</button>
    <button data-view="terminal"><span class="dot" id="dotTerminal"></span>Terminal</button>
    <button data-view="settings"><span class="dot"></span>Settings</button>
  </nav>
  <main style="flex:1;min-width:0">
  <header>
    <h1>AOBH <b>Mission Control</b></h1>
    <span class="chip" id="chipMission">MISSION —</span>
    <span class="chip off" id="chipBridge">BRIDGE —</span>
    <span class="chip off" id="chipDaemon">DAEMON —</span>
    <span class="chip off" id="chipKill">KILL SWITCH —</span>
    <span class="chip off" id="chipPhase">PHASE —</span>
    <div id="right">
      <span class="chip off" id="pulse">connecting…</span>
      <button id="btnPause">Pause</button>
    </div>
  </header>

  <div class="view on" id="view-dashboard">
  <div class="grid">
    <div class="col">
      <section><h2>Mission <span class="src">mission.json</span></h2>
        <div class="bd">
          <dl class="kv" id="missionKv"></dl>
          <div class="phase" id="phaseStrip"></div>
        </div>
      </section>
      <section><h2>Budget burn <span class="src">budgets ↔ counters</span></h2>
        <div class="bd" id="budgets"></div>
      </section>
      <section><h2>Approvals <span class="src">approvals.json</span></h2>
        <div class="bd tight" id="approvals"></div>
      </section>
      <section><h2>Daemon <span class="src">daemon.json + DAEMON_STOP</span></h2>
        <div class="bd"><dl class="kv" id="daemonKv"></dl></div>
      </section>
    </div>

    <div class="col col-c">
      <section><h2>Traffic counters <span class="src" id="cntSrc">bridge /health · 2s poll</span></h2>
        <div class="bd">
          <div class="tiles" id="counters"></div>
          <svg class="spark" viewBox="0 0 600 44" preserveAspectRatio="none" aria-hidden="true">
            <polyline id="sparkLine" fill="none" stroke="#38bdf8" stroke-width="2" points=""/>
            <polyline id="sparkFill" fill="rgba(56,189,248,.12)" stroke="none" points=""/>
          </svg>
        </div>
      </section>
      <section><h2>Engine events <span class="src">events / notifications / checkpoints / daemon_log</span></h2>
        <ul class="feed" id="feed"></ul>
      </section>
      <section><h2>Findings <span class="src">findings.json</span></h2>
        <div id="findings"></div>
      </section>
    </div>

    <div class="col">
      <section><h2>OOB interactions <span class="src">oob.json</span></h2>
        <div class="bd tight" id="oob"></div>
      </section>
      <section><h2>Novelty pipeline <span class="src">hypotheses.json</span></h2>
        <div class="bd tight" id="novelty"></div>
      </section>
      <section><h2>Coverage <span class="src">coverage.json + scope</span></h2>
        <div class="bd" id="coverage"></div>
      </section>
      <section><h2>Perimeter &amp; accounts <span class="src">waf · captcha · tamper · atap</span></h2>
        <div class="bd"><dl class="kv" id="perimeterKv"></dl></div>
      </section>
      <section><h2>REV layer <span class="src">rev_*.json</span></h2>
        <div class="bd"><dl class="kv" id="revKv"></dl></div>
      </section>
      <section><h2>Tool registry <span class="src">tools.json manifest</span></h2>
        <div class="bd tight tools" id="tools"></div>
      </section>
      <section><h2>Knowledge &amp; reports <span class="src">rag index · reports.jsonl</span></h2>
        <div class="bd"><dl class="kv" id="ragKv"></dl></div>
      </section>
    </div>
  </div>
  </div><!-- /view-dashboard -->

  <section class="view" id="view-hunter">
    <div class="grid">
      <div class="col">
        <section><h2>Daemon <span class="src">daemon.json + DAEMON_STOP</span></h2>
          <div class="bd"><dl class="kv" id="hunterDaemon"></dl></div>
        </section>
        <section><h2>Budget burn <span class="src">budgets ↔ counters</span></h2>
          <div class="bd" id="hunterBudgets"></div>
        </section>
      </div>
      <div class="col col-c">
        <section><h2>Task queue <span class="src">tasks.json</span></h2>
          <div class="bd tight" id="hunterTasks"></div>
        </section>
      </div>
      <div class="col">
        <section><h2>Approvals <span class="src">approvals.json</span></h2>
          <div class="bd tight" id="hunterApprovals"></div>
        </section>
      </div>
    </div>
  </section>

  <section class="view" id="view-recon">
    <div class="grid">
      <div class="col">
        <section><h2>Coverage matrix <span class="src">coverage.json</span></h2>
          <div class="bd" id="reconCoverage"></div>
        </section>
      </div>
      <div class="col col-c">
        <section><h2>Perimeter observations <span class="src">waf · captcha · tamper</span></h2>
          <div class="bd"><dl class="kv" id="reconPerimeter"></dl></div>
        </section>
      </div>
      <div class="col">
        <section><h2>Memory notes <span class="src">memory.json</span></h2>
          <div class="bd tight" id="reconMemory"></div>
        </section>
        <section><h2>OOB registry <span class="src">oob.json</span></h2>
          <div class="bd tight" id="reconOob"></div>
        </section>
      </div>
    </div>
  </section>

  <section class="view" id="view-findings">
    <section><h2>All findings <span class="src">findings.json</span></h2>
      <div id="findingsFull"></div>
    </section>
  </section>

  <section class="view" id="view-providers">
    <section><h2>LLM providers <span class="src">opencode.json · apiKey values stripped</span></h2>
      <div class="bd"><dl class="kv settings" id="providersKv"></dl><div class="termnote" id="providersNote"></div></div>
    </section>
    <section><h2>FreeLLMAPI gateway <span class="src">GET /api/freellmapi/status · loopback-only</span></h2>
      <div class="bd"><dl class="kv settings" id="freellmKv"></dl><div class="termnote" id="freellmNote"></div></div>
    </section>
    <section><h2>Provider switch events <span class="src">engine logs</span></h2>
      <div class="bd"><div class="termnote">The engine emits no provider-switch events (provider selection is
        OpenCode configuration, not engine state). This panel lists whatever the engine actually logged —
        nothing is synthesized.</div><ul class="feed" id="providerFeed"></ul></div>
    </section>
  </section>

  <section class="view" id="view-console">
    <section>
      <div class="conbar">
        <span class="chip" id="conMission">MISSION —</span>
        <span class="chip off" id="conDaemon">DAEMON —</span>
        <span class="chip off" id="conTasks">TASKS —</span>
        <span class="chip off" id="conFindings">FINDINGS —</span>
        <input id="conReason" placeholder="reason (optional) — e.g. pausing for the night" maxlength="200">
        <button class="act" id="conPause">Pause</button>
        <button id="conResume">Resume</button>
        <button class="no" id="conStop">Stop</button>
      </div>
    </section>
    <div class="grid">
      <div class="col col-c">
        <section><h2>Live engine feed <span class="src">WS /ws/agent · events / notifications / daemon_log</span></h2>
          <ul class="feed" id="consoleFeed"></ul>
        </section>
      </div>
      <div class="col">
        <section><h2>Task status <span class="src">tasks.json</span></h2>
          <div class="bd tight" id="conTasksList"></div>
        </section>
        <section><h2>Token usage <span class="src">engine-reported only</span></h2>
          <div class="bd"><dl class="kv" id="conTokens"></dl>
            <div class="termnote">Token usage is shown when (and only when) the engine records it; the current
            engine does not report per-provider token spend, so this stays empty rather than guessed.</div></div>
        </section>
      </div>
    </div>
  </section>

  <section class="view" id="view-terminal">
    <section class="termsec" id="termSection">
      <div class="termbar">
        <label>shell</label><select id="shellSel"></select>
        <label>working dir</label><input id="cwdInput" spellcheck="false">
        <button class="act" id="btnNewTerm">New Terminal</button>
        <button class="no" id="btnKillTerm">Kill Process</button>
        <button id="btnClearTerm">Clear</button>
        <button id="btnFullTerm">Fullscreen</button>
        <span class="chip off" id="termStatus">no session</span>
      </div>
      <div id="termTabs"></div>
      <div id="termHost"></div>
      <div class="termnote" id="termHint"></div>
    </section>
  </section>

  <section class="view" id="view-settings">
    <div class="grid">
      <div class="col">
        <section><h2>Server &amp; security <span class="src">this process</span></h2>
          <div class="bd settings"><dl class="kv" id="settingsKv"></dl></div>
        </section>
      </div>
      <div class="col col-c">
        <section><h2>Terminal limits <span class="src">aobh/terminal/security.py</span></h2>
          <div class="bd"><dl class="kv" id="settingsLimits"></dl></div>
        </section>
      </div>
      <div class="col">
        <section><h2>Data quality <span class="src">snapshot degraded list</span></h2>
          <div class="bd"><dl class="kv" id="settingsDegraded"></dl></div>
        </section>
      </div>
      <div class="col col-c">
        <section><h2>Operator authorization <span class="src">Ed25519 · signs privileged actions</span></h2>
          <div class="bd"><div class="termnote">Privileged actions (approvals, budget raises,
            hard-pause resolution, scope expansion) need a signature over a challenge bound to the
            mission, target, permission and a 15-minute expiry. The private key lives only in this
            server process — the agent cannot mint a signature. One signature = one execution.</div>
            <dl class="kv settings" id="opAuthKv">
              <dt>operation</dt><dd><input id="opOp" placeholder="budget.update | pause.resolve | approval.approve | scope.expansion" style="width:95%"></dd>
              <dt>target</dt><dd><input id="opTarget" placeholder="https://… or pause ids P-001" style="width:95%"></dd>
              <dt>permission</dt><dd><input id="opPerm" placeholder="max_requests | hard_pause | bootstrap_override | …" style="width:95%"></dd>
              <dt>approval id</dt><dd><input id="opApr" placeholder="APR-nnn or BUDGET / HARD-PAUSE / SCOPE" style="width:95%"></dd>
            </dl>
            <div style="margin-top:6px"><button class="act" id="opSignBtn">Sign authorization</button>
            <span class="src" id="opSignNote"></span></div>
            <pre class="term" id="opAuthOut" style="max-height:9em;overflow:auto"></pre>
          </div>
        </section>
      </div>
    </div>
  </section>

  <footer>
    <b>Bindings:</b> every panel reads the engagement-dir state the engine already maintains
    (<code>mission.json</code>, <code>tasks.json</code>, <code>findings.json</code>, <code>approvals.json</code>,
    <code>oob.json</code>, <code>hypotheses.json</code>, <code>coverage.json</code>, <code>waf_state.json</code>,
    <code>captcha_state.json</code>, <code>tamper.json</code>, <code>rev_*.json</code>, <code>accounts.json</code>,
    <code>caught_mail.jsonl</code>, <code>events.jsonl</code>, <code>notifications.jsonl</code>,
    <code>daemon.json</code> + <code>DAEMON_STOP</code>, <code>tools.json</code>, RAG index) and the live
    <code>GET /health</code> of the Burp bridge. Approvals decisions POST to the dashboard server, which writes
    through <code>MissionStore.update_approval</code> — the same ledger the engine reads. Absent sources are
    listed per panel; nothing is invented. <span class="degraded" id="degraded"></span>
  </footer>
  </main>
  </div><!-- /shell -->
</div>

<script nonce="__NONCE__">
(function(){
"use strict";
var paused=false, hist=[], lastState=null, isDemo=false;
var $=function(id){return document.getElementById(id);};
function el(tag,cls,text){var e=document.createElement(tag); if(cls)e.className=cls; if(text!==undefined)e.textContent=text; return e;}
function esc(s){var d=el("div"); d.textContent=String(s==null?"":s); return d.innerHTML;}
function fmt(n){return Number(n||0).toLocaleString("en-US");}
function ago(stamp){
  if(!stamp) return "";
  var s=Math.max(0,(Date.now()-new Date(stamp.replace(" ","T")).getTime())/1000|0);
  return s<60?s+"s":s<3600?(s/60|0)+"m":(s/3600|0)+"h";
}

/* ---------- header chips ---------- */
function chips(s){
  var m=s.mission||{};
  $("chipMission").textContent="MISSION "+(m.mission_id||"—")+" · "+(m.status||"absent");
  $("chipMission").className="chip "+(m.present?(m.status==="active"?"ok":"warn"):"off");
  var b=s.bridge||{};
  $("chipBridge").textContent="BRIDGE "+(b.ok?"RUNNING":"DOWN")+(b.instance?" · "+b.instance:"");
  $("chipBridge").className="chip "+(b.ok?"ok":"bad");
  var d=s.daemon||{};
  $("chipDaemon").textContent="DAEMON "+(d.pid?("PID "+d.pid+" · cycles "+(d.today_cycles||0)):(d.present?"idle":"absent"));
  $("chipDaemon").className="chip "+(d.pid?"ok":(d.present?"warn":"off"));
  $("chipKill").textContent="KILL SWITCH "+(d.kill_switch?"SET":"CLEAR");
  $("chipKill").className="chip "+(d.kill_switch?"bad":"ok");
  $("chipPhase").textContent="PHASE "+(m.phase||"—");
  $("chipPhase").className="chip cy";
  $("cntSrc").textContent=b.ok?("bridge /health · live · "+(b.instance||"")):"mission.json counters (bridge down)";
  $("degraded").textContent=s.degraded&&s.degraded.length?("degraded sources: "+s.degraded.join(" · ")):"";
}

/* ---------- mission panel ---------- */
var PHASES=["0-bootstrap","1-recon","2-test","3-close","4-report","5-report"];
var PHASE_LABELS=["BOOTSTRAP","RECON","TEST","CLOSE","REPORT"];
function mission(s){
  var m=s.mission||{}, kv=$("missionKv"); kv.innerHTML="";
  [["Target",m.target||"—"],["Program",m.program_url||"—"],["Auth ref",m.authorization_reference||"—"],
   ["Session",(m.session_minutes!=null?m.session_minutes+" min":"—")+(m.session_started_at?" since "+m.session_started_at.slice(0,19):"")],
   ["Pause reasons",m.pause_reasons||0],["Checkpoints",m.checkpoints||0],
   ["Engagement dir",s.engagement_dir||"—"]].forEach(function(r){
    var dt=el("dt",null,r[0]),dd=el("dd",null,String(r[1])); if(r[0]!=="Target"&&r[0]!=="Program"&&r[0]!=="Auth ref")dd.className="mono";
    kv.appendChild(dt);kv.appendChild(dd);});
  var strip=$("phaseStrip"); strip.innerHTML="";
  var ph=(m.phase||""),idx=PHASES.indexOf(ph);
  PHASE_LABELS.forEach(function(label,i){
    var sp=el("span",null,label);
    if(idx>=0){ if(i<idx)sp.className="done"; if(i===Math.min(idx,4))sp.className="on"; }
    else if(i===0)sp.className="on";
    strip.appendChild(sp);});
}

/* ---------- budgets ---------- */
function budgets(s){
  var host=$("budgets"); host.innerHTML="";
  var list=(s.budgets&&s.budgets.length)?s.budgets:null;
  if(!list){host.appendChild(el("div","empty","no budgets in mission.json — nothing to burn"));return;}
  list.forEach(function(b){
    var g=el("div","gauge");
    var row=el("div","row"); var lab=el("span",null,b.label);
    var val=el("b",null,fmt(b.used)+" / "+fmt(b.cap)+(b.pct!=null?"  ("+b.pct+"%)":""));
    row.appendChild(lab);row.appendChild(val);
    var bar=el("div","bar"); var i=el("i"); i.className=b.state==="ok"?"":b.state;
    i.style.width=Math.max(0,Math.min(100,b.pct||0))+"%";
    bar.appendChild(i); g.appendChild(row);g.appendChild(bar); host.appendChild(g);
  });
}

/* ---------- approvals (with POST round-trip) ---------- */
function approvals(s){
  var host=$("approvals"); host.innerHTML="";
  var a=s.approvals||{};
  if(!(a.pending||[]).length) host.appendChild(el("div","empty","no pending approvals — the agent is inside its authority"));
  (a.pending||[]).forEach(function(p){
    var c=el("div","appr");
    c.appendChild(el("div","what",p.title||p.detail||p.id));
    c.appendChild(el("div","why",(p.detail?p.detail+" · ":"")+(p.id||"")+" · requested "+ago(p.requested_at)+" ago"));
    var acts=el("div","acts");
    var yes=el("button","act","Approve"), no=el("button","no","Deny");
    [yes,no].forEach(function(btn){
      btn.addEventListener("click",function(){
        if(isDemo){decideLocal(c,btn.textContent.toLowerCase()==="approve",true);return;}
        [yes,no].forEach(function(x){x.disabled=true;});
        fetch("/api/approval",{method:"POST",headers:{"Content-Type":"application/json"},
          body:JSON.stringify({id:p.id,decision:btn.textContent.toLowerCase()==="approve"?"approved":"denied"})})
          .then(function(r){return r.json().then(function(j){return {ok:r.ok,j:j};});})
          .then(function(res){
            if(res.ok&&res.j&&res.j.ok) decideLocal(c,res.j.decision==="approved",false);
            else { c.appendChild(el("div","why","decision failed: "+((res.j&&res.j.error)||("HTTP "+res.status)))); [yes,no].forEach(function(x){x.disabled=false;}); }
          })
          .catch(function(e){c.appendChild(el("div","why","network error: "+e));[yes,no].forEach(function(x){x.disabled=false;});});
      });
    });
    acts.appendChild(yes);acts.appendChild(no); c.appendChild(acts); host.appendChild(c);
  });
  (a.decided_recent||[]).slice().reverse().forEach(function(p){
    var c=el("div","appr done");
    c.appendChild(el("div","what",p.title||p.id));
    c.appendChild(el("div","verdict "+(p.status==="approved"?"v-ok":"v-no"),
      (p.status==="approved"?"✓ approved":"✕ denied")+(p.decided_by?" by "+p.decided_by:"")+" · "+ago(p.decided_at)+" ago"));
    host.appendChild(c);
  });
}
function decideLocal(card,approved,demo){
  card.classList.add("done");
  card.querySelector(".acts").outerHTML="";
  card.appendChild(el("div","verdict "+(approved?"v-ok":"v-no"),
    (approved?"✓ approved":"✕ denied")+" · logged to approvals.json"+(demo?" (demo mode — no server)":"")));
}

/* ---------- daemon ---------- */
function daemonPanel(s){
  var d=s.daemon||{}, kv=$("daemonKv"); kv.innerHTML="";
  [["State",d.pid?("running (pid "+d.pid+")"):(d.present?"idle":"no state file")],
   ["Queue",d.queue!=null?d.queue+" target(s)":"—"],["Campaigns",d.campaigns!=null?d.campaigns:"—"],
   ["Cycles today",d.today_cycles!=null?d.today_cycles:"—"],["Started",d.started_at||"—"],
   ["Kill switch",d.kill_switch?"DAEMON_STOP present":"clear"]].forEach(function(r){
    kv.appendChild(el("dt",null,r[0]));
    var dd=el("dd",null,String(r[1])); if(r[0]!=="State")dd.className="mono";
    kv.appendChild(dd);});
}

/* ---------- counters + sparkline ---------- */
function counters(s,first){
  var host=$("counters"); host.innerHTML="";
  var c=s.counters||{};
  Object.keys(c).forEach(function(k){
    if(k==="session_started_at"||k==="last_activity")return;
    var t=el("div","tile");
    var cls=k==="send_errors"||k==="tool_errors"?"warn":(k.indexOf("rejected")===0?"bad":(k==="requests_sent"?"cy":""));
    t.appendChild(el("div","n "+cls,fmt(c[k])));
    t.appendChild(el("div","k",k));
    host.appendChild(t);
  });
  if(first&&!hist.length) for(var i=0;i<40;i++) hist.push(0);
}
function spark(){
  var v=lastState&&lastState.counters?lastState.counters.requests_sent:0;
  hist.push(v); if(hist.length>60)hist.shift();
  var pts=hist.map(function(x,i){return (i*(600/Math.max(hist.length-1,1))).toFixed(1)+","+(41-Math.min(36,(x-Math.min.apply(null,hist))/(Math.max.apply(null,hist)-Math.min.apply(null,hist)||1)*36)).toFixed(1);});
  if(pts.length){$("sparkLine").setAttribute("points",pts.join(" "));$("sparkFill").setAttribute("points","0,44 "+pts.join(" ")+" 600,44");}
}

/* ---------- events feed ---------- */
var KIND_CLS={event:"cy",notification:"warn",checkpoint:"ok",daemon:"vi"};
function feed(s){
  var host=$("feed"); host.innerHTML="";
  var items=(s.events&&s.events.feed)||[];
  if(!items.length){var li=el("li");li.appendChild(el("span","t","no events recorded yet — the engine appends to events.jsonl / notifications.jsonl"));host.appendChild(li);return;}
  items.forEach(function(e){
    var li=el("li");
    var kind=e._kind||"event";
    li.innerHTML='<span class="t">'+esc((e.created_at||"").slice(11,19))+'</span> <span class="'+(KIND_CLS[kind]||"")+'">'+esc(kind.toUpperCase())+'</span> '+
      '<b>'+esc(e.id||"")+'</b> '+esc(e.text||e.note||e.title||e.detail||e.phase||JSON.stringify(Object.keys(e)));
    host.appendChild(li);
  });
}

/* ---------- findings ---------- */
function findings(s){
  var host=$("findings"); host.innerHTML="";
  var f=s.findings||{};
  if(!(f.recent||[]).length){host.appendChild(el("div","empty","no findings yet — raise_issue writes here"));return;}
  (f.recent||[]).forEach(function(x){
    var row=el("div","find");
    row.appendChild(el("span","sev "+String(x.severity||"unrated").toLowerCase(),x.severity||"unrated"));
    var body=el("div","body");
    body.appendChild(el("div","title",(x.id?x.id+" · ":"")+(x.title||x.summary||"(untitled)")));
    if(x.target||x.endpoint||x.url)body.appendChild(el("div","where",String(x.target||x.endpoint||x.url)));
    body.appendChild(el("div","meta",[x.status,x.created_at?("raised "+ago(x.created_at)+" ago"):""].filter(Boolean).join(" · ")||"—"));
    row.appendChild(body); host.appendChild(row);
  });
}

/* ---------- oob / novelty / coverage / perimeter / rev / tools / rag ---------- */
function oobPanel(s){
  var host=$("oob"); host.innerHTML="";
  var o=s.oob||{};
  if(!(o.recent_interactions||[]).length){host.appendChild(el("div","empty","no OOB interactions — oob_register payloads appear here when they fire"));return;}
  (o.recent_interactions||[]).forEach(function(x){
    var r=el("div","row2");
    r.appendChild(el("span","proto",String(x.protocol||x.proto||"?").toUpperCase().slice(0,5)));
    r.appendChild(el("span","id",x.id||x.payload_id||"—"));
    r.appendChild(el("span","main",String(x.source||x.origin||x.detail||x.description||"")));
    r.appendChild(el("span","ago",ago(x.created_at||x.at||x.seen_at)));
    host.appendChild(r);
  });
}
function novelty(s){
  var host=$("novelty"); host.innerHTML="";
  var n=s.novelty||{};
  var items=n.recent||[];
  if(!items.length){host.appendChild(el("div","empty","no hypotheses — the novelty matrix proposes them from anomalies"));return;}
  items.forEach(function(h){
    var r=el("div","row2"); r.style.fontFamily="system-ui"; r.style.fontSize="12px";
    r.appendChild(el("span","st "+String(h.status||"proposed").toLowerCase().replace(/_/g,"_"),h.status||"proposed"));
    r.appendChild(el("span","main",(h.id?h.id+" · ":"")+(h.class_hint||"")+" — "+(h.target||h.rationale||"")));
    r.appendChild(el("span","ago",ago(h.created_at)));
    host.appendChild(r);
  });
}
function coverage(s){
  var host=$("coverage"); host.innerHTML="";
  var c=s.coverage||{};
  [["Endpoints",c.endpoints],["Classes",c.classes],["Matrix hosts",c.matrix_keys],
   ["Memory notes",(s.memory||{}).total],["Tasks",(s.tasks||{}).total]].forEach(function(r){
    var row=el("div","cov");
    row.appendChild(el("span","h",r[0]));
    var bar=el("div","bar"),i=el("i");
    i.style.width=Math.min(100,(Number(r[1])||0)/2)+"%"; bar.appendChild(i);
    row.appendChild(bar); row.appendChild(el("span","p",fmt(r[1])));
    host.appendChild(row);
  });
  if((s.tasks||{}).counts){var t=s.tasks.counts,k=Object.keys(t).join(", "),v=Object.keys(t).map(function(x){return x+":"+t[x];}).join(", ");
    var dd=el("div",null,"tasks — "+v); dd.className="mono"; dd.style.cssText="color:var(--faint);font-size:10.5px;margin-top:6px"; host.appendChild(dd);}
}
function perimeter(s){
  var kv=$("perimeterKv"); kv.innerHTML="";
  function keys(name,doc){ if(!doc||!doc.present)return "absent";
    var k=doc.keys||{}; var parts=Object.keys(k).slice(0,3).map(function(x){return x+"="+(typeof k[x]==="object"?JSON.stringify(k[x]).slice(0,40):k[x]);});
    return parts.join(", ")||"present";}
  [["WAF",keys("waf",s.waf)],["CAPTCHA",keys("captcha",s.captcha)],["Tamper",keys("tamper",s.tamper)],
   ["Accounts",((s.atap||{}).accounts||0)+" ("+JSON.stringify((s.atap||{}).accounts_by_status||{})+")"],
   ["Caught mail",(s.atap||{}).caught_mail||0]].forEach(function(r){
    kv.appendChild(el("dt",null,r[0]));
    var dd=el("dd",null,String(r[1])); dd.className="mono"; kv.appendChild(dd);});
}
function revPanel(s){
  var kv=$("revKv"); kv.innerHTML="";
  var r=s.rev||{};
  if(!r.present){kv.appendChild(el("dt",null,"state"));kv.appendChild(el("dd",null,"absent — rev_state.json appears when the REV layer runs"));return;}
  [["Present","yes"],["Model",r.model_present?"yes":"no"],["Assets",r.assets_present?"yes":"no"]].concat(
    Object.keys(r.keys||{}).slice(0,4).map(function(k){return [k,typeof r.keys[k]==="object"?JSON.stringify(r.keys[k]).slice(0,40):r.keys[k]];}))
  .forEach(function(row){kv.appendChild(el("dt",null,row[0]));var dd=el("dd",null,String(row[1]));dd.className="mono";kv.appendChild(dd);});
}
function tools(s){
  var host=$("tools"); host.innerHTML="";
  var t=s.tools||{};
  if(!t.total){host.appendChild(el("div","empty","tools.json manifest missing"));return;}
  var head=el("div",null,t.total+" tools — registry ↔ manifest contract"); head.style.cssText="color:var(--dim);font:11px var(--mono);padding:2px 0 6px";
  host.appendChild(head);
  Object.keys(t.by_group||{}).sort().forEach(function(g){
    var row=el("div","tg"); row.appendChild(el("span","g",g));
    row.appendChild(el("span","n","×"+t.by_group[g]));
    host.appendChild(row);
  });
}
function rag(s){
  var kv=$("ragKv"); kv.innerHTML="";
  [["RAG index docs",(s.reports||{}).rag_index_docs],["Engagement reports",(s.reports||{}).engagement],
   ["Memory notes",(s.memory||{}).total],["Hypothesis audit",(s.novelty||{}).audit_tail]].forEach(function(r){
    kv.appendChild(el("dt",null,r[0])); var dd=el("dd",null,fmt(r[1])); dd.className="mono"; kv.appendChild(dd);});
}

/* ---------- render + poll loop ---------- */
function render(s,first){
  lastState=s; isDemo=!!s.__demo;
  chips(s);mission(s);budgets(s);approvals(s);daemonPanel(s);counters(s,first);feed(s);
  findings(s);oobPanel(s);novelty(s);coverage(s);perimeter(s);revPanel(s);tools(s);rag(s);
  if(first)spark();
  var pulse=$("pulse");
  pulse.textContent=(s.__demo?"DEMO":"● LIVE")+" · "+(s.generated_at||"").slice(11,19);
  pulse.className="chip "+(s.__demo?"warn":"ok");
}
function poll(){
  fetch("/state",{cache:"no-store"}).then(function(r){if(!r.ok)throw new Error("HTTP "+r.status);return r.json();})
    .then(function(s){render(s,false);})
    .catch(function(){
      if(!lastState){render(Object.assign({},DEMO_STATE,{__demo:true}),true);}
      else{var pulse=$("pulse");pulse.textContent="⚠ stale — server unreachable";pulse.className="chip bad";}
    });
}
$("btnPause").addEventListener("click",function(){
  paused=!paused;$("btnPause").textContent=paused?"Resume":"Pause";});
/* =================== views: router + extra page renderers =================== */
var BOOT = window.BOOT || {shells:{}, limits:{}, engagement_dir:"(demo — no server)"};
var curView = "dashboard";
function initNav(){
  var nav=$("sideNav");
  nav.addEventListener("click", function(e){
    var btn=e.target.closest("button[data-view]"); if(!btn) return;
    curView=btn.getAttribute("data-view");
    document.querySelectorAll("nav.side button").forEach(function(b){b.classList.toggle("on",b===btn);});
    document.querySelectorAll(".view").forEach(function(v){v.classList.toggle("on", v.id==="view-"+curView);});
    if(curView==="terminal") initTerminalView();
    if(curView==="console") initConsoleView();
    if(curView==="providers") renderProviders();
    if(curView==="settings") renderSettings();
    if(curView==="terminal") setTimeout(fitActive, 60);
  });
}
function renderExtras(s){
  // nav dots
  var dotT=$("dotTerminal"); if(dotT) dotT.className="dot "+(Object.keys(TABS).some(function(k){return TABS[k].alive;})?"ok":"");
  var dotF=$("dotFindings"); if(dotF) dotF.className="dot "+((s.findings||{}).total?"ok":"");
  var dotC=$("dotConsole"); if(dotC) dotC.className="dot "+(consoleWsOpen?"ok":"");
  var dotH=$("dotHunter"); if(dotH) dotH.className="dot "+((s.daemon||{}).pid?"ok":((s.daemon||{}).present?"warn":""));
  // ---- hunter view ----
  var hd=$("hunterDaemon"); if(hd){hd.innerHTML=""; var d=s.daemon||{};
    [["State",d.pid?("running (pid "+d.pid+")"):(d.present?"idle":"no state file")],
     ["Queue",d.queue!=null?d.queue+" target(s)":"—"],["Campaigns",d.campaigns!=null?d.campaigns:"—"],
     ["Cycles today",d.today_cycles!=null?d.today_cycles:"—"],["Kill switch",d.kill_switch?"DAEMON_STOP present":"clear"]]
    .forEach(function(r){hd.appendChild(el("dt",null,r[0]));var dd=el("dd",null,String(r[1]));if(r[0]!=="State")dd.className="mono";hd.appendChild(dd);});}
  var hb=$("hunterBudgets"); if(hb){hb.innerHTML="";
    ((s.budgets||[]).length?s.budgets:[{label:"no budgets configured",used:0,cap:0,pct:0,state:""}]).forEach(function(b){
      var g=el("div","gauge");var row=el("div","row");row.appendChild(el("span",null,b.label));
      row.appendChild(el("b",null,fmt(b.used)+" / "+fmt(b.cap)+(b.pct?" ("+b.pct+"%)":"")));
      var bar=el("div","bar"),i=el("i");i.className=b.state==="ok"?"":(b.state||"");i.style.width=Math.min(100,b.pct||0)+"%";
      bar.appendChild(i);g.appendChild(row);g.appendChild(bar);hb.appendChild(g);});}
  var ht=$("hunterTasks"); if(ht){ht.innerHTML=""; var tasks=(s.tasks||{}).recent||[];
    if(!tasks.length)ht.appendChild(el("div","empty","no tasks yet — task_next claims from tasks.json"));
    tasks.forEach(function(t){var r=el("div","row2");r.style.fontFamily="system-ui";r.style.fontSize="12px";
      r.appendChild(el("span","st "+String(t.status||"queued").toLowerCase(),t.status||"queued"));
      r.appendChild(el("span","id",t.id||"—"));r.appendChild(el("span","main",t.title||""));
      r.appendChild(el("span","ago",ago(t.updated_at)));ht.appendChild(r);});}
  var ha=$("hunterApprovals"); if(ha){ha.innerHTML="";var a=s.approvals||{};
    if(!(a.pending||[]).length)ha.appendChild(el("div","empty","no pending approvals"));
    (a.pending||[]).concat(a.decided_recent||[]).forEach(function(p){var c=el("div","appr"+(p.status&&p.status!=="pending"?" done":""));
      c.appendChild(el("div","what",p.title||p.id));
      c.appendChild(el("div","why",(p.id||"")+" · "+(p.status||"pending")));
      ha.appendChild(c);});}
  // ---- recon view ----
  var rc=$("reconCoverage"); if(rc){rc.innerHTML=""; var c=s.coverage||{};
    [["Endpoints",c.endpoints],["Classes",c.classes],["Matrix hosts",c.matrix_keys],["Memory notes",(s.memory||{}).total]]
    .forEach(function(r){var row=el("div","cov");row.appendChild(el("span","h",r[0]));
      var bar=el("div","bar"),i=el("i");i.style.width=Math.min(100,(Number(r[1])||0)/2)+"%";bar.appendChild(i);
      row.appendChild(bar);row.appendChild(el("span","p",fmt(r[1])));rc.appendChild(row);});}
  var rp=$("reconPerimeter"); if(rp){rp.innerHTML="";
    function keys(doc){if(!doc||!doc.present)return "absent";var k=doc.keys||{};
      return Object.keys(k).slice(0,3).map(function(x){return x+"="+(typeof k[x]==="object"?JSON.stringify(k[x]).slice(0,44):k[x]);}).join(", ")||"present";}
    [["WAF",keys(s.waf)],["CAPTCHA",keys(s.captcha)],["Tamper",keys(s.tamper)]].forEach(function(r){
      rp.appendChild(el("dt",null,r[0]));var dd=el("dd",null,String(r[1]));dd.className="mono";rp.appendChild(dd);});}
  var rm=$("reconMemory"); if(rm){rm.innerHTML="";var mem=(s.memory||{}).recent||[];
    if(!mem.length)rm.appendChild(el("div","empty","no memory notes"));
    mem.forEach(function(m){var r=el("div","row2");r.appendChild(el("span","main",m.text||""));rm.appendChild(r);});}
  var ro=$("reconOob"); if(ro){ro.innerHTML="";var o=s.oob||{};
    ro.appendChild(el("div","empty",(o.payloads||0)+" payloads · "+(o.interactions||0)+" interactions"));}
  // ---- findings page ----
  var ff=$("findingsFull"); if(ff){ff.innerHTML="";var f=s.findings||{};
    if(!(f.recent||[]).length)ff.appendChild(el("div","empty","no findings yet"));
    (f.recent||[]).forEach(function(x){var row=el("div","find");
      row.appendChild(el("span","sev "+String(x.severity||"unrated").toLowerCase(),x.severity||"unrated"));
      var body=el("div","body");body.appendChild(el("div","title",(x.id?x.id+" · ":"")+(x.title||"(untitled)")));
      if(x.target||x.endpoint||x.url)body.appendChild(el("div","where",String(x.target||x.endpoint||x.url)));
      body.appendChild(el("div","meta",[x.status,x.created_at?("raised "+ago(x.created_at)+" ago"):""].filter(Boolean).join(" · ")||"—"));
      row.appendChild(body);ff.appendChild(row);});
    var sev=f.by_severity||{},sum=Object.keys(sev).map(function(k){return k+":"+sev[k];}).join(" · ");
    var head=el("div","termnote",sum?("by severity — "+sum):"");ff.appendChild(head);}
  // ---- settings view ----
  var sk=$("settingsKv"); if(sk && sk.childElementCount===0){
    [["Engagement dir",BOOT.engagement_dir||"—"],["Bind","127.0.0.1 by default; --host override is explicit"],
     ["WebSocket auth","per-server token + same-origin Origin check"],
     ["Control endpoints","loopback-only POST/DELETE"],
     ["Child env","credential-looking variables stripped before spawn"],
     ["Server logs","redacted (known secret values + credential patterns)"]].forEach(function(r){
      sk.appendChild(el("dt",null,r[0]));var dd=el("dd",null,String(r[1]));sk.appendChild(dd);});}
  var sl=$("settingsLimits"); if(sl && sl.childElementCount===0){
    var L=BOOT.limits||{};
    [["Max live sessions",L.max_sessions||8],["Idle timeout",((L.idle_timeout_s||1800)/60)+" min (reaper)"],
     ["Replay buffer","200 KB scrollback on reconnect"],["Input chunk cap","4 KB per write"],
     ["Frame cap","1 MB"]].forEach(function(r){sl.appendChild(el("dt",null,r[0]));
      var dd=el("dd",null,String(r[1]));dd.className="mono";sl.appendChild(dd);});}
  var sd=$("settingsDegraded"); if(sd){sd.innerHTML="";
    var dg=(s.degraded||[]);
    sd.appendChild(el("dd",null,dg.length?("absent sources: "+dg.join(" · ")):"none — every source readable"));}
}
function renderProviders(){
  var kv=$("providersKv"), note=$("providersNote"), feed=$("providerFeed");
  if(!kv) return; kv.innerHTML=""; note.textContent="loading…";
  if(isDemo){note.textContent="DEMO mode — no server: provider config is read by the dashboard server (GET /api/providers)";return;}
  fetch("/api/providers",{cache:"no-store"}).then(function(r){return r.json();}).then(function(p){
    kv.innerHTML="";note.textContent=p.note||"";
    if(!p.present)return;
    [["Default model",p.model||"—"],["Default agent",p.default_agent||"—"]].forEach(function(r){
      kv.appendChild(el("dt",null,r[0]));var dd=el("dd",null,String(r[1]));dd.className="mono";kv.appendChild(dd);});
    Object.keys(p.providers||{}).forEach(function(pid){var v=p.providers[pid];
      kv.appendChild(el("dt",null,pid));
      var dd=el("dd",null,(v.name||pid)+" · env: "+((v.env||[]).join(",")||"—")+" · models: "+((v.models||[]).join(",")||"—")+" · "+(v.package||""));
      dd.className="mono";kv.appendChild(dd);});
    if(feed){feed.innerHTML="";(lastState&&(lastState.events&&lastState.events.feed)||[]).forEach(function(e){
      var li=el("li");li.innerHTML='<span class="t">'+esc((e.created_at||"").slice(11,19))+'</span> '+esc(e.text||e.note||e.title||"");feed.appendChild(li);});}
  }).catch(function(){note.textContent="failed to load /api/providers";});
  renderFreellm();
}
function renderFreellm(){
  var kv=$("freellmKv"), note=$("freellmNote");
  if(!kv) return; kv.innerHTML=""; note.textContent="probing gateway…";
  if(isDemo){note.textContent="DEMO mode — no server: the status endpoint is GET /api/freellmapi/status";return;}
  fetch("/api/freellmapi/status",{cache:"no-store"}).then(function(r){return r.json();}).then(function(d){
    kv.innerHTML=""; note.textContent=d.note||"";
    var up = d.availability && d.availability.gateway_up;
    var gateState = up ? "gateway reachable" : "gateway unreachable";
    [["Gateway URL",(d.gateway&&d.gateway.url)||"—"],
     ["Connection",gateState+((d.gateway&&d.gateway.http_status)?(" · HTTP "+d.gateway.http_status):"")+((d.gateway&&d.gateway.latency_ms!=null)?(" · "+d.gateway.latency_ms+" ms"):"")],
     ["Authentication",(d.auth&&d.auth.state||"—")+(d.auth&&d.auth.key_present?" (key present, value never echoed)":" (FREELLMAPI_API_KEY unset)")],
     ["Active model alias",d.active_model||"—"],
     ["Available aliases",Object.keys(d.aliases||{}).map(function(k){return k+" → "+d.aliases[k];}).join(", ")||"—"],
     ["Upstream model catalog",(d.models&&d.models.count!=null)?(d.models.count+" models · auto: "+((d.models.auto_aliases||[]).join(", ")||"—")):"unknown (see connection)"],
     ["Last connection check",(d.checks&&d.checks.last_check_at)||"—"],
     ["Last successful check",(d.checks&&d.checks.last_success_at)||"—"],
     ["Gateway error",(d.error&&d.error.kind)?(d.error.kind+(d.error.message?": "+d.error.message:"")):"none"],
     ["Z.ai alternative",(d.zai&&d.zai.configured)?("configured · "+(d.zai.models||[]).join(",")+(d.zai.key_present?" · key present":" · key unset")+" · "+(d.zai.baseURL||"")):"not configured"]
    ].forEach(function(r){
      kv.appendChild(el("dt",null,r[0]));
      var dd=el("dd",null,String(r[1]));dd.className="mono";kv.appendChild(dd);});
  }).catch(function(){note.textContent="failed to load /api/freellmapi/status"; kv.innerHTML="";});
}
function renderSettings(){ /* rendered in renderExtras; kept for explicit nav hook */ }

/* =================== Agent Console =================== */
var consoleWs=null, consoleWsOpen=false, consoleReady=false;
function initConsoleView(){
  if(consoleReady) return; consoleReady=true;
  $("conPause").addEventListener("click",function(){agentControlAction("pause");});
  $("conResume").addEventListener("click",function(){agentControlAction("resume");});
  $("conStop").addEventListener("click",function(){agentControlAction("stop");});
  var os=$("opSignBtn");
  if(os) os.addEventListener("click",function(){
    var body={operation:$("opOp").value.trim(),target:$("opTarget").value.trim(),
              permission:$("opPerm").value.trim(),approval_id:$("opApr").value.trim(),ttl_minutes:15};
    $("opSignNote").textContent="signing…";
    fetch("/api/operator/authorize",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify(body)}).then(function(r){return r.json();}).then(function(d){
        if(d.ok){$("opAuthOut").textContent=JSON.stringify(d.operator_auth,null,1);
          $("opSignNote").textContent="single-use — hand the operator_auth document to the engine action";}
        else {$("opAuthOut").textContent="";$("opSignNote").textContent=d.error||"failed";}});
  });
  consoleConnect();
}
function consoleConnect(){
  if(isDemo){setChip($("conMission"),"MISSION demo","warn");return;}
  try{ consoleWs=new WebSocket((location.protocol==="https:"?"wss://":"ws://")+location.host+"/ws/agent?token="+encodeURIComponent(BOOT.token||"")); }
  catch(e){return;}
  consoleWs.onopen=function(){consoleWsOpen=true;};
  consoleWs.onclose=function(){consoleWsOpen=false;
    if(curView==="console")setTimeout(consoleConnect,5000);};
  consoleWs.onmessage=function(ev){
    try{var m=JSON.parse(ev.data);}catch(e){return;}
    var rec=m.record||{};
    var li=el("li");
    var kind=(rec.kind||"event").toLowerCase();
    var cls=kind.indexOf("notif")===0?"warn":(kind.indexOf("daemon")===0?"vi":"cy");
    var r=rec.record||{};
    li.innerHTML='<span class="t">'+esc((r.created_at||"").slice(11,19))+'</span> <span class="'+cls+'">'+
      esc(kind.toUpperCase())+'</span> <b>'+esc(r.id||"")+'</b> '+
      esc(r.text||r.subject||r.note||r.title||r.detail||JSON.stringify(Object.keys(r)));
    var host=$("consoleFeed"); host.insertBefore(li,host.firstChild);
    while(host.childElementCount>300)host.removeChild(host.lastChild);
  };
}
function agentControlAction(action){
  if(isDemo){setChip($("conMission"),"MISSION demo — control disabled","warn");return;}
  var reason=($("conReason").value||"").slice(0,200);
  [ $("conPause"),$("conResume"),$("conStop") ].forEach(function(b){b.disabled=true;});
  fetch("/api/agent/control",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({action:action,reason:reason})})
    .then(function(r){return r.json().then(function(j){return {ok:r.ok,j:j,s:r.status};});})
    .then(function(res){
      [ $("conPause"),$("conResume"),$("conStop") ].forEach(function(b){b.disabled=false;});
      var chip=$("conMission");
      if(res.ok&&res.j.ok){setChip(chip,"CONTROL "+action+" ✓ "+(res.j.status||""),"ok");}
      else{setChip(chip,"CONTROL "+action+" ✗ "+((res.j&&res.j.error)||"HTTP "+res.s),"bad");}
      poll();
    })
    .catch(function(e){[ $("conPause"),$("conResume"),$("conStop") ].forEach(function(b){b.disabled=false;});
      setChip($("conMission"),"CONTROL failed: "+e,"bad");});
}
function setChip(elm,text,cls){if(!elm)return;elm.textContent=text;elm.className="chip "+(cls||"");}
function renderConsoleChips(s){
  var m=s.mission||{}; setChip($("conMission"),"MISSION "+(m.mission_id||"—")+" · "+(m.status||"absent"), m.present?(m.status==="active"?"ok":"warn"):"off");
  var d=s.daemon||{}; setChip($("conDaemon"),"DAEMON "+(d.pid?("PID "+d.pid):"idle")+(d.kill_switch?" · KILL":" "), d.pid?"ok":(d.kill_switch?"bad":"off"));
  var t=(s.tasks||{}).counts||{}; setChip($("conTasks"),"TASKS "+Object.keys(t).map(function(k){return k+":"+t[k];}).join(", "), "cy");
  var f=(s.findings||{}).by_severity||{}; setChip($("conFindings"),"FINDINGS "+Object.keys(f).map(function(k){return k+":"+f[k];}).join(", "), "cy");
  var ct=$("conTasksList"); if(ct){ct.innerHTML="";((s.tasks||{}).recent||[]).forEach(function(x){
    var r=el("div","row2");r.style.fontFamily="system-ui";r.style.fontSize="12px";
    r.appendChild(el("span","st "+String(x.status||"queued").toLowerCase(),x.status||"queued"));
    r.appendChild(el("span","main",x.title||""));ct.appendChild(r);});}
}

/* =================== Terminal =================== */
var TABS={}, activeSid=null, xtermReady=false, termInit=false;
var XTCDN="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/";
var FITCDN="https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/";
function initTerminalView(){
  if(termInit) return; termInit=true;
  var sel=$("shellSel"); sel.innerHTML="";
  var shells=BOOT.shells||{}, def=BOOT.default_shell;
  var ids=Object.keys(shells);
  if(!ids.length) sel.appendChild(new Option("no shells detected",""));
  ids.forEach(function(id){sel.appendChild(new Option((shells[id].name||id)+" — "+(shells[id].kind||""),id));});
  if(def&&shells[def])sel.value=def;
  $("cwdInput").placeholder="default: VigilTrace-AI repo root";
  $("btnNewTerm").addEventListener("click",newTerminal);
  $("btnKillTerm").addEventListener("click",killActive);
  $("btnClearTerm").addEventListener("click",function(){var t=TABS[activeSid];if(t)t.term.clear();});
  $("btnFullTerm").addEventListener("click",function(){
    var sec=$("termSection");sec.classList.toggle("fs");setTimeout(fitActive,80);});
  loadXterm(function(){xtermReady=true;termHint();});
  termHint();
}
function termHint(){
  var L=BOOT.limits||{};
  $("termHint").innerHTML="shells: "+esc(Object.keys(BOOT.shells||{}).join(", ")||"—")+
    " · caps: "+esc(String(L.max_sessions||8))+" live / "+esc(String((L.idle_timeout_s||1800)/60))+"min idle reaper"+
    " · copy: Ctrl+Shift+C · paste: Ctrl+Shift+V · disconnect keeps the shell running (Kill Process ends it)"+
    (xtermReady?"":" · xterm.js loading from CDN — without network the terminal cannot render (sessions still work via the REST API)");
}
function loadXterm(cb){
  if(window.Terminal&&window.FitAddon){cb();return;}
  var css=document.createElement("link");css.rel="stylesheet";
  css.href="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.min.css";document.head.appendChild(css);
  var s=document.createElement("script");s.src=XTCDN+"xterm.min.js";
  s.onload=function(){var f=document.createElement("script");f.src=FITCDN+"addon-fit.min.js";
    f.onload=cb;f.onerror=cb;document.head.appendChild(f);};
  s.onerror=cb;document.head.appendChild(s);
}
function newTerminal(){
  if(isDemo){setChip($("termStatus"),"DEMO — no server","warn");return;}
  if(!xtermReady){setChip($("termStatus"),"xterm.js still loading…","warn");return;}
  var shellId=$("shellSel").value; if(!shellId){setChip($("termStatus"),"no shell detected","bad");return;}
  var cwd=($("cwdInput").value||"").trim();
  setChip($("termStatus"),"creating…","warn");
  fetch("/api/terminal",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({shell_id:shellId,cwd:cwd,cols:100,rows:30})})
    .then(function(r){return r.json().then(function(j){return {ok:r.ok,j:j};});})
    .then(function(res){
      if(!res.ok||!res.j.ok){setChip($("termStatus"),"create failed: "+((res.j&&res.j.error)||"HTTP"),"bad");return;}
      makeTab(res.j.session.id, res.j.session);
    })
    .catch(function(e){setChip($("termStatus"),"network error: "+e,"bad");});
}
function makeTab(sid, meta){
  if(TABS[sid]){activateTab(sid);return;}
  var host=document.createElement("div");host.style.minHeight="380px";
  var term=new window.Terminal({cursorBlink:true,fontSize:14,family:"ui-monospace,Consolas,monospace",
    scrollback:5000,theme:{background:"#070b10",foreground:"#d5dde8",cursor:"#38bdf8",
    selectionBackground:"#1c3a52"}});
  var fit=new window.FitAddon.FitAddon();term.loadAddon(fit);
  term.open(host);fit.fit();
  var tab=TABS[sid]={sid:sid,term:term,fit:fit,host:host,ws:null,alive:true,mode:(meta&&meta.mode)||"",shell:(meta&&meta.shell_name)||""};
  var bar=document.createElement("div");bar.className="tab";bar.setAttribute("data-sid",sid);
  bar.innerHTML='<span class="st"></span><span>'+esc(sid+" · "+tab.shell)+'</span><span class="x" title="close view">✕</span>';
  bar.addEventListener("click",function(e){
    if(e.target.classList.contains("x")){closeTabView(sid);return;}
    activateTab(sid);});
  $("termTabs").appendChild(bar);
  term.onData(function(d){if(tab.ws&&tab.ws.readyState===1)tab.ws.send(JSON.stringify({type:"input",data:d}));});
  term.attachCustomKeyEventHandler(function(ev){
    if(ev.type==="keydown"&&ev.ctrlKey&&ev.shiftKey&&(ev.key==="C"||ev.key==="c")){
      var selTxt=term.getSelection();if(selTxt){navigator.clipboard&&navigator.clipboard.writeText(selTxt);}
      return false;}
    if(ev.type==="keydown"&&ev.ctrlKey&&ev.shiftKey&&(ev.key==="V"||ev.key==="v")){
      navigator.clipboard&&navigator.clipboard.readText().then(function(t){
        if(t&&tab.ws&&tab.ws.readyState===1)tab.ws.send(JSON.stringify({type:"input",data:t}));});
      return false;}
    return true;});
  connectTab(tab);
  activateTab(sid);
}
function connectTab(tab){
  var proto=(location.protocol==="https:"?"wss://":"ws://");
  var ws=new WebSocket(proto+location.host+"/ws/terminal/"+tab.sid+"?token="+encodeURIComponent(BOOT.token||""));
  tab.ws=ws;
  ws.onopen=function(){tab.alive=true;paintTabs();};
  ws.onmessage=function(ev){
    var m;try{m=JSON.parse(ev.data);}catch(e){return;}
    if(m.type==="output")tab.term.write(m.data);
    else if(m.type==="replay"){tab.term.write("\\x1b[2K\\r");tab.term.write(m.data);}
    else if(m.type==="exit"){tab.alive=false;paintTabs();}
    else if(m.type==="hello"){tab.mode=m.session&&m.session.mode||"";termHint();paintTabs();}
  };
  ws.onclose=function(){tab.ws=null;paintTabs();};
}
function activateTab(sid){
  activeSid=sid;
  var host=$("termHost");host.innerHTML="";
  var tab=TABS[sid];
  if(tab){host.appendChild(tab.host);tab.term.focus();setTimeout(fitActive,50);
    if(!tab.ws)connectTab(tab);}
  paintTabs();
}
function fitActive(){
  var tab=TABS[activeSid];if(!tab||!xtermReady)return;
  try{tab.fit.fit();
    if(tab.ws&&tab.ws.readyState===1)
      tab.ws.send(JSON.stringify({type:"resize",cols:tab.term.cols,rows:tab.term.rows}));}catch(e){}
}
function paintTabs(){
  document.querySelectorAll(".tab").forEach(function(bar){
    var sid=bar.getAttribute("data-sid"),tab=TABS[sid];
    bar.classList.toggle("on",sid===activeSid);
    var st=bar.querySelector(".st");
    st.className="st "+(tab&&tab.ws?"ok":(tab&&tab.alive?"":"bad"));
  });
  var tab=TABS[activeSid];
  if(tab){var stTxt=tab.ws?"● CONNECTED":(tab.alive?"○ shell alive — reconnecting on click":"✕ shell exited ("+(tab.mode||"")+")");
    setChip($("termStatus"),stTxt+" · "+tab.sid+" · "+tab.shell,tab.ws?"ok":(tab.alive?"warn":"bad"));}
  else setChip($("termStatus"),"no session","off");
}
function closeTabView(sid){
  var tab=TABS[sid];if(!tab)return;
  if(tab.ws)tab.ws.close();
  tab.term.dispose();tab.host.remove();
  delete TABS[sid];
  var bar=document.querySelector('.tab[data-sid="'+sid+'"]');if(bar)bar.remove();
  var rest=Object.keys(TABS);
  if(activeSid===sid)activateTab(rest.length?rest[rest.length-1]:null);
  else paintTabs();
}
function killActive(){
  var sid=activeSid;
  if(!sid){setChip($("termStatus"),"no active session","off");return;}
  if(isDemo)return;
  fetch("/api/terminal/"+sid,{method:"DELETE"}).then(function(r){return r.json();}).then(function(j){
    if(j.ok){var tab=TABS[sid];if(tab)tab.alive=false;closeTabView(sid);}
    else setChip($("termStatus"),"kill failed: "+(j.error||"?"),"bad");
  }).catch(function(e){setChip($("termStatus"),"kill failed: "+e,"bad");});
}
window.addEventListener("resize",function(){setTimeout(fitActive,120);});

var _render=render;
render=function(s,first){_render(s,first);renderExtras(s);renderConsoleChips(s);};
poll(); spark(); setInterval(function(){ if(paused) return; spark(); poll(); },2000);
initNav();
initTerminalView();
initConsoleView();
})();
</script>
</body>
</html>
"""

# Embedded fallback so the page stays reviewable without a running engine.
DEMO_STATE = {
    "generated_at": "2026-12-06T12:00:00", "engagement_dir": "(demo — no server)",
    "mission": {"present": True, "mission_id": "M-1", "target": "https://api.example.com",
                "program_url": "https://hackerone.com/example-corp",
                "authorization_reference": "H1 example-corp · contract 2026-11-04",
                "status": "active", "phase": "2-test", "session_started_at": "2026-12-06T09:37:00",
                "session_minutes": 143.2, "pause_reasons": 0, "checkpoints": 4},
    "bridge": {"ok": True, "source": "live", "instance": "br-20261206T0915-a1b2c3d4", "mode": "standalone",
               "counters": {"requests_sent": 2312, "fuzz_requests": 318, "redirect_following_requests": 41,
                            "send_errors": 7, "tool_calls": 487, "tool_errors": 5,
                            "rejected_out_of_scope": 9, "rejected_other": 2}, "error": ""},
    "counters": {"requests_sent": 2312, "fuzz_requests": 318, "redirect_following_requests": 41,
                 "send_errors": 7, "tool_calls": 487, "tool_errors": 5,
                 "rejected_out_of_scope": 9, "rejected_other": 2},
    "budgets": [
        {"key": "max_requests", "label": "requests", "used": 2312, "cap": 6000, "pct": 38.5, "state": "ok"},
        {"key": "max_fuzz_requests", "label": "fuzz", "used": 318, "cap": 500, "pct": 63.6, "state": "warn"},
        {"key": "max_tool_calls", "label": "tool_calls", "used": 487, "cap": 900, "pct": 54.1, "state": "ok"},
        {"key": "max_session_minutes", "label": "session_minutes", "used": 143.2, "cap": 240, "pct": 59.7, "state": "ok"}],
    "tasks": {"total": 14, "counts": {"done": 6, "running": 2, "ready": 3, "queued": 3},
              "recent": [{"id": "T-9", "title": "Fuzz /api/v2/search (SQLi ladder)", "status": "running"},
                         {"id": "T-8", "title": "IDOR probe /api/v2/invoices", "status": "done"}]},
    "memory": {"total": 11, "recent": [{"text": "cloudflare WAF on api.* — 412 on ' OR", "kind": "intel"}]},
    "events": {"feed": [
        {"created_at": "2026-12-06T11:59:40", "_kind": "event", "text": "tool send_http_request ok 200 84ms /api/v2/orders/1043"},
        {"created_at": "2026-12-06T11:59:02", "_kind": "notification", "text": "MED finding F-2 needs validator sign-off"},
        {"created_at": "2026-12-06T11:58:31", "_kind": "checkpoint", "phase": "2-test", "note": "SQLi confirmed on /api/v2/search"},
        {"created_at": "2026-12-06T11:57:12", "_kind": "daemon", "text": "cycle 34 budget ok"}],
        "sources": {"events": 21, "notifications": 4, "checkpoints": 4, "daemon_log": 9}},
    "findings": {"total": 5, "by_severity": {"critical": 0, "high": 1, "medium": 2, "low": 1, "info": 1, "unrated": 0},
                 "recent": [
                     {"id": "F-1", "title": "SQLi — boolean-based, /api/v2/search", "severity": "high", "status": "confirmed", "created_at": "2026-12-06T11:58:31"},
                     {"id": "F-2", "title": "Reflected XSS — /newsletter", "severity": "medium", "status": "raised", "created_at": "2026-12-06T11:41:10"},
                     {"id": "F-3", "title": "IDOR — /api/v2/invoices/{id}", "severity": "medium", "status": "confirmed", "created_at": "2026-12-06T11:22:00"}]},
    "approvals": {"pending_count": 2, "total": 3,
                  "pending": [{"id": "APR-2", "title": "Tier-2 task T-9: fuzz auth endpoint", "detail": "fuzz budget 40 remaining",
                               "requested_at": "2026-12-06T11:52:00", "status": "pending"},
                              {"id": "APR-3", "title": "send → staging.api.example.com", "detail": "adjacent host, not in scope.md",
                               "requested_at": "2026-12-06T11:55:00", "status": "pending"}],
                  "decided_recent": [{"id": "APR-1", "title": "add_to_scope api.example.com", "status": "approved",
                                      "decided_at": "2026-12-06T10:12:00", "decided_by": "operator"}]},
    "oob": {"payloads": 6, "interactions": 4, "recent_interactions": [
        {"id": "oob-7f3a", "protocol": "DNS", "source": "api.example.com→oob.probe", "created_at": "2026-12-06T11:59:19"},
        {"id": "oob-9c21", "protocol": "HTTP", "source": "POST /callback ssrf-1", "created_at": "2026-12-06T11:57:03"}]},
    "novelty": {"total": 3, "counts": {"proposed": 1, "in_testing": 1, "confirmed": 1},
                "recent": [{"id": "H-3", "class_hint": "graphql", "target": "/graphql", "status": "proposed", "created_at": "2026-12-06T11:50:00"},
                           {"id": "H-2", "class_hint": "cache", "target": "/admin ETag", "status": "in_testing", "created_at": "2026-12-06T11:30:00"},
                           {"id": "H-1", "class_hint": "anomaly", "target": "PUT /api/v2/users", "status": "confirmed", "created_at": "2026-12-06T10:44:00"}],
                "audit_tail": 12},
    "tamper": {"present": True, "keys": {"rounds": 7, "findings": 1}},
    "waf": {"present": True, "keys": {"hosts": {"api.example.com": "cloudflare"}, "blocked": 3}},
    "captcha": {"present": True, "keys": {"sites": 1, "solves": 2, "human_fallback": True}},
    "rev": {"present": True, "keys": {"artifacts": 3, "js_bundles": 2}, "model_present": True, "assets_present": True},
    "atap": {"accounts": 2, "accounts_by_status": {"active": 2}, "caught_mail": 4},
    "coverage": {"endpoints": 84, "classes": 8, "matrix_keys": 3},
    "daemon": {"present": True, "pid": 41337, "started_at": "2026-12-06T09:40:00", "queue": 2,
               "campaigns": 3, "today_cycles": 34, "kill_switch": False},
    "reports": {"engagement": 2, "rag_index_docs": 4560},
    "tools": {"total": 72, "by_group": {"orchestrator": 14, "burp-bridge": 15, "rag": 6, "atap": 8,
                                        "waf": 5, "captcha": 4, "novelty": 5, "rev": 6, "tamper": 4, "veteran": 5}},
    "degraded": [],
}

