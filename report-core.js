const qParams = new URLSearchParams(window.location.search);
    const esc = (value) => String(value ?? '').replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#039;'}[s]));

    function getPakoPayloadFromHash() {
      const hash = window.location.hash || '';
      if (!hash.startsWith('#pako:')) return null;
      return hash.slice('#pako:'.length);
    }

    function gunzipFromBase64Url(input) {
      if (!window.pako) {
        throw new Error('Pako library is not available in this browser session.');
      }
      const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((input.length + 3) % 4);
      const binary = atob(padded);
      const bytes = Uint8Array.from(binary, ch => ch.charCodeAt(0));
      return window.pako.ungzip(bytes, { to: 'string' });
    }

    function normalizeSeverity(value) {
      const v = String(value || '').toLowerCase().trim();
      return ['critical','high','medium','low','info','unknown'].includes(v) ? v : 'unknown';
    }

    function parseLicenses(item) {
      return (item.licenses || []).map(e => e?.license?.id || e?.license?.name).filter(Boolean);
    }

    function licenseClass(name) {
      const n = String(name || '').toLowerCase();
      if (n.includes('mit')) return 'lic-permissive';
      if (n.includes('apache') || n.includes('bsd')) return 'lic-notice';
      if (n.includes('gpl') || n.includes('agpl') || n.includes('lgpl')) return 'lic-copyleft';
      if (n.includes('proprietary') || n.includes('commercial')) return 'lic-restricted';
      return 'lic-unknown';
    }

    function typeBadge(type) {
      return `<span class="badge type-${esc((type || 'unknown').toLowerCase())}">${esc(String(type || 'unknown').toUpperCase())}</span>`;
    }

    function severityBadge(sev) {
      return `<span class="badge sev-${esc(normalizeSeverity(sev))}">${esc(normalizeSeverity(sev).toUpperCase())}</span>`;
    }

    function sourceBadge(src) {
      const raw = String(src || 'Unknown');
      const n = raw.toLowerCase();
      if (n.includes('nvd')) return '<span class="badge src-nvd" title="' + esc(raw) + '">NVD</span>';
      if (n.includes('github')) return '<span class="badge src-github" title="' + esc(raw) + '">GITHUB</span>';
      if (n.includes('internal')) return '<span class="badge src-internal" title="' + esc(raw) + '">INTERNAL</span>';
      return '<span class="badge src-other" title="' + esc(raw) + '">' + esc(raw.toUpperCase()) + '</span>';
    }

    function listJoin(arr) {
      return arr && arr.length ? arr.map(esc).join('<br>') : '-';
    }

    function buildEntities(bom) {
      const entities = {};
      const meta = bom?.metadata?.component || {};
      if (meta['bom-ref']) {
        entities[meta['bom-ref']] = {
          ref: meta['bom-ref'], type: meta.type || 'application', name: meta.name || meta['bom-ref'],
          version: meta.version || '', licenses: parseLicenses(meta), kind: 'metadata-component'
        };
      }
      (bom.components || []).forEach(comp => {
        const ref = comp['bom-ref'] || comp.purl;
        if (!ref) return;
        entities[ref] = {
          ref, type: comp.type || 'library', name: comp.name || ref,
          version: comp.version || '', licenses: parseLicenses(comp), kind: 'component'
        };
      });
      (bom.services || []).forEach(svc => {
        const ref = svc['bom-ref'];
        if (!ref) return;
        entities[ref] = { ref, type: 'service', name: svc.name || ref, version: svc.version || '', licenses: [], kind: 'service' };
      });
      return entities;
    }

    function buildGraph(bom, entities) {
      const graph = {};
      Object.keys(entities).forEach(ref => graph[ref] = []);
      (bom.dependencies || []).forEach(dep => {
        const ref = dep.ref;
        if (!ref) return;
        graph[ref] = (dep.dependsOn || []).filter(x => typeof x === 'string');
        graph[ref].forEach(c => { if (!graph[c]) graph[c] = []; });
      });
      return graph;
    }

    function reverseGraph(graph) {
      const rev = {};
      Object.keys(graph).forEach(k => rev[k] = []);
      Object.entries(graph).forEach(([src, tgts]) => tgts.forEach(t => {
        if (!rev[t]) rev[t] = [];
        rev[t].push(src);
      }));
      return rev;
    }

    function collectDependents(starts, rev) {
      const seen = new Set();
      const stack = [...starts];
      while (stack.length) {
        const node = stack.pop();
        (rev[node] || []).forEach(parent => {
          if (!seen.has(parent)) { seen.add(parent); stack.push(parent); }
        });
      }
      return seen;
    }

    function componentLabel(ref, entities) {
      const e = entities[ref];
      if (!e) return ref;
      return `${e.name || ref} ${e.version || ''}`.trim();
    }

    function parseVulns(bom) {
      return (bom.vulnerabilities || []).map(v => {
        const r = (v.ratings || [])[0] || {};
        return {
          id: v.id || v['bom-ref'] || 'UNKNOWN',
          source: v?.source?.name || '',
          severity: normalizeSeverity(r.severity || 'unknown'),
          score: r.score,
          description: v.description || '',
          affects: (v.affects || []).map(a => a.ref).filter(Boolean)
        };
      });
    }

    function sankeyData(graph, entities) {
      return {
        nodes: Object.keys(graph).map(name => ({ name })),
        links: Object.entries(graph).flatMap(([source, targets]) => targets.map(target => ({ source, target, value: 1 }))),
        labels: Object.fromEntries(Object.keys(graph).map(ref => [ref, componentLabel(ref, entities)]))
      };
    }

    function renderLayout(root, title, bom) {
      root.innerHTML = `
        <section class="hero">
          <h1>${esc(title)}</h1>
          <div class="sub">CycloneDX report generated on ${esc(new Date().toISOString())}</div>
          <div class="sub">Timestamp: ${esc(bom?.metadata?.timestamp || '-')} Â· Tool: ${esc((bom?.metadata?.tools?.components?.[0]?.name || '-'))} ${esc((bom?.metadata?.tools?.components?.[0]?.version || ''))}</div>
        </section>

        <section class="section">
          <h2>Summary</h2>
          <div class="grid" id="summaryGrid"></div>
        </section>

        <section class="section">
          <h2>Components chart</h2>
          <p class="chart-help">Use controls to zoom in/out for large dependency graphs.</p>
          <div class="chart-controls">
            <button id="chartZoomIn" class="chart-btn" type="button">Zoom in</button>
            <button id="chartZoomOut" class="chart-btn" type="button">Zoom out</button>
            <button id="chartZoomReset" class="chart-btn" type="button">Reset</button>
          </div>
          <div class="card"><div id="chart"></div></div>
        </section>

        <section class="section">
          <h2>Components table</h2>
          <div class="filters">
            <input id="componentSearch" type="text" placeholder="Search component, version, dependency, license or vulnerability..." />
            <select id="componentTypeFilter">
              <option value="all">All types</option>
              <option value="application">Application</option>
              <option value="library">Library</option>
              <option value="service">Service</option>
            </select>
            <select id="componentRiskFilter">
              <option value="all">All risk states</option>
              <option value="direct">With direct vulnerabilities</option>
              <option value="transitive">With transitive risk</option>
              <option value="any">With any risk</option>
              <option value="none">No known risk</option>
            </select>
            <div id="componentCount" class="hint">0 shown</div>
          </div>
          <div class="card table-wrap">
            <table id="componentsTable">
              <thead><tr><th>Component</th><th>Type</th><th>Version</th><th>Direct dependencies</th><th>Licenses</th><th>Direct vulnerabilities</th><th>Transitive risk (1 hop)</th></tr></thead>
              <tbody></tbody>
            </table>
          </div>
        </section>

        <section class="section">
          <h2>Vulnerabilities table</h2>
          <div class="filters">
            <input id="vulnSearch" type="text" placeholder="Search vulnerability id, source, description or affected component..." />
            <select id="vulnSeverityFilter">
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
              <option value="unknown">Unknown</option>
            </select>
            <select id="vulnImpactFilter">
              <option value="all">All impact types</option>
              <option value="direct">Directly affecting components</option>
              <option value="transitive">With transitive impact</option>
              <option value="both">Direct + transitive</option>
            </select>
            <div id="vulnCount" class="hint">0 shown</div>
          </div>
          <div class="card table-wrap">
            <table id="vulnerabilitiesTable">
              <thead><tr><th>Vulnerability</th><th>Severity</th><th>Score</th><th>Directly affected components</th><th>Transitively affected components</th><th>Source</th><th>Description</th></tr></thead>
              <tbody></tbody>
            </table>
          </div>
        </section>

        <div class="footer">Generated from CycloneDX ${esc(bom?.specVersion || '-')}.</div>
      `;
    }

    function renderSummary(entities, graph, vulns) {
      const sev = { critical:0, high:0, medium:0, low:0, info:0, unknown:0 };
      vulns.forEach(v => sev[normalizeSeverity(v.severity)]++);
      const veryLow = sev.info + sev.unknown;
      const uniqueLic = new Set(Object.values(entities).flatMap(e => e.licenses || [])).size;
      const roots = (() => {
        const incoming = Object.fromEntries(Object.keys(graph).map(k => [k,0]));
        Object.values(graph).forEach(t => t.forEach(n => incoming[n] = (incoming[n] || 0) + 1));
        return Object.values(incoming).filter(x => x === 0).length;
      })();

      document.getElementById('summaryGrid').innerHTML = `
        <div class="kpi"><div class="label">Components + Services</div><div class="value">${Object.keys(entities).length}</div></div>
        <div class="kpi"><div class="label">Dependencies Edges</div><div class="value">${Object.values(graph).reduce((a,b)=>a+b.length,0)}</div></div>
        <div class="kpi"><div class="label">Vulnerabilities</div><div class="value">${vulns.length}</div>
          <div class="sev-mini-grid">
            <div class="sev-mini sev-critical">${sev.critical}</div>
            <div class="sev-mini sev-high">${sev.high}</div>
            <div class="sev-mini sev-medium">${sev.medium}</div>
            <div class="sev-mini sev-low">${sev.low}</div>
            <div class="sev-mini sev-info">${veryLow}</div>
          </div>
        </div>
        <div class="kpi"><div class="label">Critical / High</div><div class="value">${sev.critical} / ${sev.high}</div></div>
        <div class="kpi"><div class="label">Licenses (unique)</div><div class="value">${uniqueLic}</div></div>
        <div class="kpi"><div class="label">Root Nodes</div><div class="value">${roots}</div></div>
      `;
    }

    function renderChart(graph, entities) {
      const raw = sankeyData(graph, entities);
      const chartContainer = document.getElementById('chart');
      const chartSection = chartContainer?.closest('.section');
      const chart = echarts.init(chartContainer);

      const connectedRefs = new Set();
      raw.links.forEach(link => {
        connectedRefs.add(link.source);
        connectedRefs.add(link.target);
      });

      const useFiltered = connectedRefs.size > 0 && connectedRefs.size < raw.nodes.length;
      const sk = useFiltered
        ? {
            nodes: raw.nodes.filter(n => connectedRefs.has(n.name)),
            links: raw.links,
            labels: Object.fromEntries(
              Object.entries(raw.labels).filter(([ref]) => connectedRefs.has(ref))
            )
          }
        : raw;

      const nodeCount = sk.nodes.length;
      const baseHeight = Math.max(560, Math.min(1300, 240 + nodeCount * 12));

      if (sk.links.length === 0) {
        if (chartSection) {
          chartSection.style.display = 'none';
        }
        chart.dispose();
        return;
      }

      const baseNodeGap = nodeCount > 120 ? 3 : nodeCount > 80 ? 5 : nodeCount > 40 ? 8 : 10;
      const baseNodeWidth = nodeCount > 120 ? 8 : nodeCount > 80 ? 10 : 14;
      let zoomScale = 1;

      const applyChart = () => {
        const scaledNodeWidth = Math.max(4, Math.round(baseNodeWidth * zoomScale));
        const scaledNodeGap = Math.max(2, Math.round(baseNodeGap * zoomScale));
        const scaledHeight = Math.max(420, Math.round(baseHeight * zoomScale));
        const labelWidth = Math.max(120, Math.round(200 * zoomScale));

        chartContainer.style.height = `${scaledHeight}px`;

        chart.setOption({
          backgroundColor: 'transparent',
          tooltip: {
            trigger: 'item',
            formatter: function (p) {
              if (p.dataType === 'edge') {
                const src = sk.labels[p.data.source] || p.data.source;
                const tgt = sk.labels[p.data.target] || p.data.target;
                return '<strong>' + esc(src) + '</strong> â†’ <strong>' + esc(tgt) + '</strong>';
              }
              return '<strong>' + esc(sk.labels[p.data.name] || p.data.name) + '</strong>';
            }
          },
          series: [{
            type: 'sankey',
            data: sk.nodes,
            links: sk.links,
            left: 10,
            right: 150,
            top: 10,
            bottom: 10,
            nodeWidth: scaledNodeWidth,
            nodeGap: scaledNodeGap,
            nodeAlign: 'justify',
            draggable: true,
            lineStyle: { color: '#7c5cff', opacity: 0.35, curveness: 0.5 },
            itemStyle: { color: '#7c5cff', borderColor: '#10172d', borderWidth: 1 },
            label: {
              color: document.body.classList.contains('light') ? '#152033' : '#dbe7ff',
              overflow: 'truncate',
              width: labelWidth,
              formatter: p => sk.labels[p.name] || p.name
            },
            emphasis: { focus: 'adjacency' }
          }]
        }, true);
        chart.resize();
      };

      applyChart();

      const zoomInBtn = document.getElementById('chartZoomIn');
      const zoomOutBtn = document.getElementById('chartZoomOut');
      const zoomResetBtn = document.getElementById('chartZoomReset');

      if (zoomInBtn) {
        zoomInBtn.addEventListener('click', () => {
          zoomScale = Math.min(2.4, +(zoomScale + 0.2).toFixed(2));
          applyChart();
        });
      }
      if (zoomOutBtn) {
        zoomOutBtn.addEventListener('click', () => {
          zoomScale = Math.max(0.6, +(zoomScale - 0.2).toFixed(2));
          applyChart();
        });
      }
      if (zoomResetBtn) {
        zoomResetBtn.addEventListener('click', () => {
          zoomScale = 1;
          applyChart();
        });
      }

      window.addEventListener('resize', () => chart.resize());
    }

    function renderTables(entities, graph, vulns) {
      const vulnByComponent = {};
      vulns.forEach(v => v.affects.forEach(ref => (vulnByComponent[ref] = (vulnByComponent[ref] || []).concat([v.id]))));

      const compBody = document.querySelector('#componentsTable tbody');
      compBody.innerHTML = Object.entries(entities)
        .sort((a,b) => (a[1].name || '').localeCompare(b[1].name || ''))
        .map(([ref, info]) => {
          const deps = graph[ref] || [];
          const direct = [...new Set(vulnByComponent[ref] || [])];
          const trans = [...new Set(deps.flatMap(d => vulnByComponent[d] || []))];
          return `<tr data-type="${esc((info.type||'').toLowerCase())}" data-direct-vulns="${direct.length}" data-transitive-vulns="${trans.length}">
            <td>${esc(componentLabel(ref, entities))}</td>
            <td>${typeBadge(info.type)}</td>
            <td>${esc(info.version || '')}</td>
            <td>${listJoin(deps.map(d => componentLabel(d, entities)))}</td>
            <td>${(info.licenses||[]).length ? (info.licenses||[]).map(l => `<span class="badge ${licenseClass(l)}">${esc(l)}</span>`).join(' ') : '<span class="badge lic-unknown">NO LICENSE</span>'}</td>
            <td>${listJoin(direct)}</td>
            <td>${listJoin(trans)}</td>
          </tr>`;
        }).join('');

      const rev = reverseGraph(graph);
      const vulnSection = document.querySelector('#vulnerabilitiesTable')?.closest('.section');
      if (vulns.length === 0) {
        if (vulnSection) {
          vulnSection.style.display = 'none';
        }
        return;
      }

      const vulnBody = document.querySelector('#vulnerabilitiesTable tbody');
      vulnBody.innerHTML = vulns
        .sort((a,b) => String(b.severity).localeCompare(String(a.severity)))
        .map(v => {
          const trans = [...collectDependents(v.affects, rev)].filter(x => !v.affects.includes(x));
          return `<tr data-severity="${esc(normalizeSeverity(v.severity))}" data-direct-count="${v.affects.length}" data-transitive-count="${trans.length}">
            <td>${esc(v.id)}</td>
            <td>${severityBadge(v.severity)}</td>
            <td>${esc(v.score == null ? '-' : v.score)}</td>
            <td>${listJoin(v.affects.map(r => componentLabel(r, entities)))}</td>
            <td>${listJoin(trans.map(r => componentLabel(r, entities)))}</td>
            <td>${sourceBadge(v.source)}</td>
            <td>${esc(v.description.length > 260 ? v.description.slice(0,260) + '...' : v.description)}</td>
          </tr>`;
        }).join('');
    }

    function setupFilters() {
      const cRows = () => [...document.querySelectorAll('#componentsTable tbody tr')];
      const applyComp = () => {
        const qv = document.getElementById('componentSearch').value.trim().toLowerCase();
        const type = document.getElementById('componentTypeFilter').value;
        const risk = document.getElementById('componentRiskFilter').value;
        let shown = 0;
        cRows().forEach(row => {
          const txt = row.textContent.toLowerCase();
          const rowType = row.getAttribute('data-type') || '';
          const d = Number(row.getAttribute('data-direct-vulns') || '0');
          const t = Number(row.getAttribute('data-transitive-vulns') || '0');
          const ok = (type === 'all' || rowType === type)
            && (!qv || txt.includes(qv))
            && (risk === 'all' || (risk === 'direct' && d > 0) || (risk === 'transitive' && t > 0) || (risk === 'any' && (d > 0 || t > 0)) || (risk === 'none' && d === 0 && t === 0));
          row.style.display = ok ? '' : 'none';
          if (ok) shown++;
        });
        document.getElementById('componentCount').textContent = `${shown} shown`;
      };

      const vRows = () => [...document.querySelectorAll('#vulnerabilitiesTable tbody tr')];
      const applyVuln = () => {
        const qv = document.getElementById('vulnSearch').value.trim().toLowerCase();
        const sev = document.getElementById('vulnSeverityFilter').value;
        const imp = document.getElementById('vulnImpactFilter').value;
        let shown = 0;
        vRows().forEach(row => {
          const txt = row.textContent.toLowerCase();
          const rowSev = row.getAttribute('data-severity') || 'unknown';
          const d = Number(row.getAttribute('data-direct-count') || '0');
          const t = Number(row.getAttribute('data-transitive-count') || '0');
          const ok = (!qv || txt.includes(qv))
            && (sev === 'all' || rowSev === sev)
            && (imp === 'all' || (imp === 'direct' && d > 0) || (imp === 'transitive' && t > 0) || (imp === 'both' && d > 0 && t > 0));
          row.style.display = ok ? '' : 'none';
          if (ok) shown++;
        });
        document.getElementById('vulnCount').textContent = `${shown} shown`;
      };

      ['componentSearch','componentTypeFilter','componentRiskFilter'].forEach(id => {
        document.getElementById(id).addEventListener('input', applyComp);
        document.getElementById(id).addEventListener('change', applyComp);
      });
      ['vulnSearch','vulnSeverityFilter','vulnImpactFilter'].forEach(id => {
        document.getElementById(id).addEventListener('input', applyVuln);
        document.getElementById(id).addEventListener('change', applyVuln);
      });

      applyComp();
      applyVuln();
    }

    async function loadBomFromQuery() {
      const pakoPayload = getPakoPayloadFromHash();
      if (!pakoPayload) {
        throw new Error('Missing payload. Use URL fragment #pako:<compressed-base64>.');
      }

      const text = gunzipFromBase64Url(pakoPayload);
      return JSON.parse(text);
    }

    function renderError(err) {
      document.getElementById('appRoot').innerHTML = `
        <div class="error-panel">
          <h2 style="margin-top:0">Cannot render report</h2>
          <div>${esc(String(err.message || err))}</div>
          <div style="margin-top:8px">Expected URL format: <strong>report.html?title=My%20Report#pako:&lt;compressed-payload&gt;</strong></div>
          <div style="margin-top:4px">or open from <a href="index.html" style="color:#b5c8ff">index.html</a>.</div>
        </div>
      `;
    }

    async function main() {
      try {
        const template = (qParams.get('template') || 'main').toLowerCase();
        if (template === 'light') document.body.classList.add('light');

        const bom = await loadBomFromQuery();
        const title = qParams.get('title') || `${bom?.metadata?.component?.name || 'CycloneDX SBOM'} - Security & Dependency Report`;

        renderLayout(document.getElementById('appRoot'), title, bom);

        const entities = buildEntities(bom);
        const graph = buildGraph(bom, entities);
        const vulns = parseVulns(bom);

        renderSummary(entities, graph, vulns);
        renderChart(graph, entities);
        renderTables(entities, graph, vulns);
        setupFilters();
      } catch (err) {
        renderError(err);
      }
    }

    main();
  
