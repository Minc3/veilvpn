(function () {
  'use strict';

  const state = {
    tunnel: null,
    profiles: [],
    wifi: { connected: false, ssid: '', localIpv4s: [] },
    exportProfile: null,
    editingAndroidRouting: null,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => { t.hidden = true; }, 3500);
  }

  function formatBytes(b) {
    if (!b || b < 1024) return (b || 0) + ' B';
    const kb = b / 1024;
    if (kb < 1024) return kb.toFixed(1) + ' KB';
    const mb = kb / 1024;
    if (mb < 1024) return mb.toFixed(2) + ' MB';
    return (mb / 1024).toFixed(2) + ' GB';
  }

  function splitCSV(str) {
    return (str || '')
      .split(/[,\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (_) {}
    if (!res.ok) {
      throw new Error(data.error || ('Request failed (' + res.status + ')'));
    }
    return data;
  }

  async function refreshAll() {
    const data = await api('/api/state');
    state.tunnel = data.tunnel;
    state.profiles = data.profiles || [];
    state.wifi = data.wifi || { connected: false, ssid: '', localIpv4s: [] };
    render();
  }

  function connectEventStream() {
    const es = new EventSource('/api/events');
    es.onmessage = (ev) => {
      try {
        const prev = state.tunnel;
        const next = JSON.parse(ev.data);
        state.tunnel = next;
        renderStatus();
        // Only rebuild profile cards when tunnel membership/status actually changes (not on 1s RX/TX ticks)
        const cardsChanged = !prev ||
          prev.status !== next.status ||
          prev.activeProfileId !== next.activeProfileId ||
          prev.primaryProfileId !== next.primaryProfileId;
        if (cardsChanged) {
          renderProfiles();
        }
      } catch (_) {}
    };
    es.onerror = () => {
      es.close();
      setTimeout(connectEventStream, 2500);
    };
  }

  function defaultProfile() {
    return state.profiles.find((p) => p.isDefault) || state.profiles[0] || null;
  }

  function render() {
    renderHeader();
    renderStatus();
    renderProfiles();
  }

  function renderHeader() {
    const t = state.tunnel;
    if (!t) return;
    $('platform-badge').textContent = t.platform === 'windows' ? 'Windows' : 'Linux / Ubuntu';
    $('version-badge').textContent = 'v' + (t.appVersion || '1.6.0');
    $('btn-export-all').hidden = state.profiles.length === 0;

    const privBanner = $('priv-banner');
    if (!t.privileged) {
      privBanner.hidden = false;
      $('priv-banner-text').textContent = t.platform === 'windows'
        ? 'You can manage, import, and download configs now. To connect a VPN tunnel, launch VeilVPN as Administrator (use Start-VeilVPN-Admin.bat or right-click VeilVPN.exe -> Run as administrator).'
        : 'You can manage, import, and download configs now. To connect a VPN tunnel, launch via Ubuntu Applications menu (Polkit) or run "sudo veilvpn" in terminal.';
    } else {
      privBanner.hidden = true;
    }

    const w = state.wifi;
    if (w && w.ssid) {
      $('wifi-indicator').textContent = 'Wi-Fi: ' + w.ssid;
    } else if (w && w.localIpv4s && w.localIpv4s.length) {
      $('wifi-indicator').textContent = 'LAN: ' + w.localIpv4s[0];
    } else {
      $('wifi-indicator').textContent = '';
    }
  }

  function renderStatus() {
    const t = state.tunnel;
    if (!t) return;

    const def = defaultProfile();
    const card = $('status-card');
    const shield = $('status-shield');
    const label = $('status-label');
    const sub = $('status-subtitle');
    const primaryBtn = $('btn-primary-action');
    const fullBtn = $('btn-full-route');

    let color = '#94a3b8';
    let text = 'Disconnected';
    let icon = '🛡️';
    if (t.status === 'CONNECTED') { color = '#22c55e'; text = 'Connected'; }
    else if (t.status === 'CONNECTING') { color = '#f59e0b'; text = t.retryMessage ? 'Retrying…' : 'Connecting…'; }
    else if (t.status === 'PAUSED_ON_TRUSTED_WIFI') { color = '#0ea5e9'; text = 'Paused on Trusted Wi-Fi'; }
    else if (t.status === 'ERROR') { color = '#f87171'; text = 'Error'; }

    shield.textContent = icon;
    shield.style.background = color + '22';
    label.textContent = text;
    label.style.color = color;

    if (t.status === 'PAUSED_ON_TRUSTED_WIFI') {
      sub.textContent = (t.primaryProfileName || t.activeProfileName || 'VPN') +
        ' paused on ' + (t.pausedSsid || 'trusted Wi-Fi') + ' — will auto-reconnect when disconnected';
    } else if (t.status === 'DISCONNECTED') {
      sub.textContent = def ? ('Default: ' + def.name) : 'Import a config or create a WireGuard / HTTPS-443 profile below';
    } else {
      sub.textContent = t.activeProfileName || 'Active VPN tunnel';
    }

    const active = t.status === 'CONNECTED' || t.status === 'CONNECTING' ||
      t.status === 'PAUSED_ON_TRUSTED_WIFI' || (t.status === 'ERROR' && !!t.activeProfileId);

    if (active) {
      primaryBtn.hidden = false;
      primaryBtn.className = 'btn btn-danger';
      primaryBtn.textContent = t.status === 'PAUSED_ON_TRUSTED_WIFI' ? 'Turn Off' : 'Stop';
      primaryBtn.onclick = () => api('/api/disconnect', { method: 'POST' }).catch((e) => showToast(e.message));
    } else if (def) {
      primaryBtn.hidden = false;
      primaryBtn.className = 'btn btn-primary';
      primaryBtn.textContent = 'Connect';
      primaryBtn.onclick = () => connectProfile(def.id);
    } else {
      primaryBtn.hidden = true;
    }

    const showFullBtn = t.status === 'CONNECTED' && t.canToggleFullRoute;
    fullBtn.hidden = !showFullBtn;
    if (showFullBtn) {
      fullBtn.className = t.fullRouteOverride ? 'btn btn-primary' : 'btn btn-outline';
      fullBtn.textContent = t.fullRouteOverride ? '✓ Full Route' : 'Full Route';
      fullBtn.onclick = () => api('/api/full-route', {
        method: 'POST',
        body: JSON.stringify({ enabled: !t.fullRouteOverride }),
      }).catch((e) => showToast(e.message));
    }

    const fullActive = t.fullRouteOverride && t.canToggleFullRoute &&
      (t.status === 'CONNECTED' || t.status === 'CONNECTING');
    card.classList.toggle('full-route-active', fullActive);
    $('full-route-banner').hidden = !fullActive;

    const autoEl = $('autoswitch-banner');
    if (t.autoSwitchedReason && (t.status === 'CONNECTED' || t.status === 'CONNECTING')) {
      autoEl.hidden = false;
      autoEl.textContent = 'Auto-switched from ' + (t.primaryProfileName || 'default') + ' on ' + t.autoSwitchedReason;
    } else {
      autoEl.hidden = true;
    }

    const retryEl = $('retry-banner');
    retryEl.hidden = !(t.retryMessage && t.status === 'CONNECTING');
    retryEl.textContent = t.retryMessage || '';

    const errEl = $('error-banner');
    errEl.hidden = !t.errorMessage;
    errEl.textContent = t.errorMessage || '';

    const det = $('connected-details');
    det.hidden = t.status !== 'CONNECTED';
    if (t.status === 'CONNECTED') {
      $('detail-mode').textContent = t.activeVpnType === 'VEIL_TLS' ? 'HTTPS/443 (VeilTLS)' : 'WireGuard';
      $('detail-ip').textContent = t.assignedIp || '—';
      $('detail-route').textContent = t.activeRouteSummary || '—';
      $('detail-dns').textContent = t.activeDnsSummary || '—';
      $('detail-rx').textContent = formatBytes(t.stats && t.stats.rxBytes);
      $('detail-tx').textContent = formatBytes(t.stats && t.stats.txBytes);
    }
  }

  function renderProfiles() {
    const list = $('profiles-list');
    $('profiles-heading').textContent = 'VPN Profiles (' + state.profiles.length + ')';
    list.innerHTML = '';

    if (state.profiles.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'card empty-card';
      empty.innerHTML = `
        <h3>No VPN profiles yet</h3>
        <p>Import a <code>.veilvpn.json</code> bundle downloaded from your Android VeilVPN app, import a WireGuard <code>.conf</code> / VeilTLS URI, or create a new profile.</p>
        <div class="empty-actions">
          <button class="btn btn-primary" id="empty-import">Import Config</button>
          <button class="btn btn-outline" id="empty-vt">Add HTTPS/443</button>
          <button class="btn btn-outline" id="empty-wg">Add WireGuard</button>
        </div>`;
      list.appendChild(empty);
      $('empty-import').onclick = openImportModal;
      $('empty-vt').onclick = () => openEditor(null, 'VEIL_TLS');
      $('empty-wg').onclick = () => openEditor(null, 'WIREGUARD');
      return;
    }

    const nameById = {};
    state.profiles.forEach((p) => { nameById[p.id] = p.name; });
    const t = state.tunnel || {};

    state.profiles.forEach((p) => {
      const card = document.createElement('div');
      card.className = 'card';

      const isActive = (t.activeProfileId === p.id || t.primaryProfileId === p.id) &&
        (t.status === 'CONNECTED' || t.status === 'CONNECTING');
      const isPaused = (t.primaryProfileId === p.id || t.activeProfileId === p.id) &&
        t.status === 'PAUSED_ON_TRUSTED_WIFI';

      const endpoint = p.type === 'WIREGUARD'
        ? (p.wireGuard && p.wireGuard.endpoint) || ''
        : ((p.veilTls && p.veilTls.serverHost) || '') + ':' + ((p.veilTls && p.veilTls.serverPort) || 443);

      const top = document.createElement('div');
      top.className = 'profile-card-top';

      const info = document.createElement('div');
      const titleEl = document.createElement('div');
      titleEl.className = 'profile-title';
      titleEl.textContent = p.name;
      const epEl = document.createElement('div');
      epEl.className = 'profile-endpoint';
      epEl.textContent = endpoint;
      info.append(titleEl, epEl);

      const actions = document.createElement('div');
      actions.className = 'profile-actions';

      const starBtn = document.createElement('button');
      starBtn.className = 'icon-btn' + (p.isDefault ? ' star-active' : '');
      starBtn.title = p.isDefault ? 'Default profile' : 'Set as default';
      starBtn.textContent = p.isDefault ? '★' : '☆';
      starBtn.onclick = async () => {
        try {
          await api('/api/profiles/' + encodeURIComponent(p.id) + '/default', { method: 'POST' });
          await refreshAll();
        } catch (e) { showToast(e.message); }
      };

      const dlBtn = document.createElement('button');
      dlBtn.className = 'icon-btn';
      dlBtn.title = 'Download / Export Config';
      dlBtn.textContent = '⤓';
      dlBtn.onclick = () => openExportModal(p);

      const editBtn = document.createElement('button');
      editBtn.className = 'icon-btn';
      editBtn.title = 'Edit profile';
      editBtn.textContent = '✎';
      editBtn.onclick = () => openEditor(p, p.type);

      const delBtn = document.createElement('button');
      delBtn.className = 'icon-btn';
      delBtn.title = 'Delete profile';
      delBtn.textContent = '🗑';
      delBtn.onclick = async () => {
        if (!confirm('Delete "' + p.name + '" and its stored keys from this device?')) return;
        try {
          await api('/api/profiles/' + encodeURIComponent(p.id), { method: 'DELETE' });
          await refreshAll();
          showToast('Deleted ' + p.name);
        } catch (e) { showToast(e.message); }
      };

      const connBtn = document.createElement('button');
      connBtn.className = isActive ? 'btn btn-danger btn-sm' : 'btn btn-primary btn-sm';
      connBtn.textContent = isActive ? 'Disconnect' : (isPaused ? 'Resume Now' : 'Connect');
      connBtn.onclick = () => {
        if (isActive) {
          api('/api/disconnect', { method: 'POST' }).catch((e) => showToast(e.message));
        } else {
          connectProfile(p.id);
        }
      };

      actions.append(starBtn, dlBtn, editBtn, delBtn, connBtn);
      top.append(info, actions);
      card.appendChild(top);

      const chips = document.createElement('div');
      chips.className = 'chips';
      const addChip = (txt, cls = 'chip') => {
        const c = document.createElement('span');
        c.className = cls;
        c.textContent = txt;
        chips.appendChild(c);
      };

      if (p.isDefault) addChip('Default', 'chip chip-accent');
      addChip(p.type === 'VEIL_TLS' ? 'HTTPS/443 VeilTLS' : 'WireGuard');

      const r = p.routing || {};
      if (r.portRoutingMode && r.portRoutingMode !== 'DISABLED' && r.routedPorts && r.routedPorts.length) {
        const prefix = r.portRoutingMode === 'ONLY_SELECTED_PORTS' ? 'Ports Only: ' : 'Ports + Split: ';
        const preview = r.routedPorts.slice(0, 3).join(', ') + (r.routedPorts.length > 3 ? ' +' + (r.routedPorts.length - 3) : '');
        addChip(prefix + preview, 'chip chip-port');
      } else {
        const inc = r.includedCidrs || ['0.0.0.0/0'];
        const exc = r.excludedCidrs || [];
        if (inc.length === 1 && inc[0] === '0.0.0.0/0' && exc.length === 0) {
          addChip('All IPv4');
        } else {
          addChip('Split IP (' + inc.length + ' in / ' + exc.length + ' out)');
        }
      }

      if (r.dnsRoutingMode === 'VPN_CUSTOM') addChip('DNS: Custom VPN');
      else if (r.dnsRoutingMode === 'BYPASS_VPN') addChip('DNS: Bypass');
      else addChip('DNS: Over VPN');

      const pauseRules = [...(r.autoDisableSsids || []), ...(r.autoDisableSubnets || [])];
      if (pauseRules.length) {
        addChip('Auto-Pause: ' + pauseRules.slice(0, 2).join(', '));
      }
      const swRules = [...(r.autoSwitchSsids || []), ...(r.autoSwitchSubnets || [])];
      if (r.autoSwitchProfileId && nameById[r.autoSwitchProfileId] && swRules.length) {
        addChip('Switch → ' + nameById[r.autoSwitchProfileId]);
      }

      card.appendChild(chips);
      list.appendChild(card);
    });
  }

  async function connectProfile(id) {
    try {
      await api('/api/connect', { method: 'POST', body: JSON.stringify({ profileId: id }) });
    } catch (e) {
      showToast(e.message);
    }
  }

  function openEditor(profile, type) {
    const isEdit = !!profile;
    const pType = isEdit ? profile.type : type;
    $('editor-title').textContent = (isEdit ? 'Edit ' : 'New ') + (pType === 'VEIL_TLS' ? 'HTTPS/443 (VeilTLS)' : 'WireGuard') + ' Profile';
    $('ed-id').value = isEdit ? profile.id : '';
    $('ed-type').value = pType;
    $('ed-name').value = isEdit ? profile.name : (pType === 'VEIL_TLS' ? 'HTTPS/443 VPN' : 'WireGuard VPN');
    $('ed-default').checked = isEdit ? !!profile.isDefault : (state.profiles.length === 0);
    $('editor-error').hidden = true;
    $('vt-derived-pub-row').hidden = true;
    $('wg-derived-pub-row').hidden = true;

    // Reset all revealed secret inputs back to masked password mode
    document.querySelectorAll('.toggle-secret').forEach((btn) => {
      const inp = $(btn.getAttribute('data-target'));
      if (inp) inp.type = 'password';
      btn.textContent = 'Show';
    });

    // Preserve Android per-app split-tunnel rules across Desktop edits
    state.editingAndroidRouting = (profile && profile.routing) ? {
      appRoutingMode: profile.routing.appRoutingMode || 'ALL_APPS',
      selectedPackages: Array.isArray(profile.routing.selectedPackages) ? [...profile.routing.selectedPackages] : [],
    } : { appRoutingMode: 'ALL_APPS', selectedPackages: [] };

    $('ed-veiltls-section').hidden = pType !== 'VEIL_TLS';
    $('ed-wg-section').hidden = pType !== 'WIREGUARD';

    const vt = (profile && profile.veilTls) || {};
    $('vt-host').value = vt.serverHost || '';
    $('vt-port').value = vt.serverPort || 443;
    $('vt-sni').value = vt.sniHost || '';
    $('vt-server-pub').value = vt.serverPublicKey || '';
    $('vt-client-priv').value = vt.clientPrivateKey || '';
    $('vt-psk').value = vt.presharedKey || '';
    $('vt-pin').value = vt.spkiPin || '';
    $('vt-path').value = vt.upgradePath || '/api/v1/sync';
    $('vt-th').value = vt.tokenHeader || 'X-Veil-Token';
    $('vt-rh').value = vt.responseHeader || 'X-Veil-Session';
    $('vt-pad').value = vt.maxPadding !== undefined ? vt.maxPadding : 48;

    const wg = (profile && profile.wireGuard) || {};
    $('wg-priv').value = wg.privateKey || '';
    $('wg-addr').value = wg.addresses || '10.0.0.2/32';
    $('wg-dns').value = wg.dns || '1.1.1.1';
    $('wg-mtu').value = wg.mtu || 1420;
    $('wg-peer-pub').value = wg.peerPublicKey || '';
    $('wg-endpoint').value = wg.endpoint || '';
    $('wg-psk').value = wg.presharedKey || '';
    $('wg-ka').value = wg.persistentKeepalive !== undefined ? wg.persistentKeepalive : 25;

    const r = (profile && profile.routing) || {};
    $('rt-port-mode').value = r.portRoutingMode || 'DISABLED';
    $('rt-ports').value = (r.routedPorts || []).join(', ');
    $('rt-ports-box').hidden = $('rt-port-mode').value === 'DISABLED';
    $('rt-inc-cidrs').value = (r.includedCidrs && r.includedCidrs.length ? r.includedCidrs : ['0.0.0.0/0']).join(', ');
    $('rt-exc-cidrs').value = (r.excludedCidrs || []).join(', ');
    $('rt-dns-mode').value = r.dnsRoutingMode || 'VPN_SERVER';
    $('rt-custom-dns').value = (r.customDnsServers && r.customDnsServers.length ? r.customDnsServers : ['1.1.1.1', '9.9.9.9']).join(', ');
    $('rt-pause-ssids').value = (r.autoDisableSsids || []).join(', ');
    $('rt-pause-subnets').value = (r.autoDisableSubnets || []).join(', ');
    $('rt-switch-ssids').value = (r.autoSwitchSsids || []).join(', ');
    $('rt-switch-subnets').value = (r.autoSwitchSubnets || []).join(', ');

    const sel = $('rt-switch-id');
    sel.innerHTML = '<option value="">None</option>';
    state.profiles
      .filter((other) => !isEdit || other.id !== profile.id)
      .forEach((other) => {
        const opt = document.createElement('option');
        opt.value = other.id;
        opt.textContent = other.name + ' (' + (other.type === 'VEIL_TLS' ? 'HTTPS/443' : 'WireGuard') + ')';
        sel.appendChild(opt);
      });
    sel.value = r.autoSwitchProfileId || '';

    $('editor-modal').hidden = false;
  }

  function openImportModal() {
    $('imp-file').value = '';
    $('imp-name').value = 'Imported VPN';
    $('imp-content').value = '';
    $('import-error').hidden = true;
    $('import-modal').hidden = false;
  }

  function openExportModal(profile) {
    state.exportProfile = profile;
    const isWG = profile.type === 'WIREGUARD';
    const stdFmt = isWG ? 'conf' : 'uri';
    const stdLabel = isWG ? 'WireGuard .conf' : 'VeilTLS URI (.veiltls.txt)';
    $('export-title').textContent = 'Download Config — ' + profile.name;
    $('export-desc').textContent = 'Download "' + profile.name + '" to easily copy to VeilVPN on Android, Windows, or Ubuntu Linux (or standard WireGuard).';
    $('btn-dl-bundle').href = '/api/export?id=' + encodeURIComponent(profile.id) + '&format=bundle';
    $('btn-dl-standard').href = '/api/export?id=' + encodeURIComponent(profile.id) + '&format=' + stdFmt;
    $('btn-dl-standard').textContent = 'Download ' + stdLabel;
    $('btn-copy-standard').textContent = 'Copy ' + stdLabel + ' to Clipboard';
    $('btn-copy-standard').onclick = async () => {
      try {
        const res = await fetch('/api/export?id=' + encodeURIComponent(profile.id) + '&format=' + stdFmt + '&inline=1', { credentials: 'same-origin' });
        if (!res.ok) throw new Error('Failed to export config');
        const txt = await res.text();
        await navigator.clipboard.writeText(txt);
        $('export-msg').textContent = 'Copied ' + stdLabel + ' to clipboard!';
        $('export-msg').hidden = false;
      } catch (e) {
        showToast(e.message);
      }
    };
    $('export-msg').hidden = true;
    $('export-modal').hidden = false;
  }

  // Event bindings
  $('btn-add-menu').onclick = (e) => {
    e.stopPropagation();
    $('add-menu').hidden = !$('add-menu').hidden;
  };
  document.addEventListener('click', () => { $('add-menu').hidden = true; });
  document.querySelectorAll('[data-new-type]').forEach((btn) => {
    btn.onclick = () => {
      $('add-menu').hidden = true;
      openEditor(null, btn.getAttribute('data-new-type'));
    };
  });

  $('btn-import').onclick = openImportModal;
  $('btn-export-all').onclick = () => {
    if (!confirm('Download all ' + state.profiles.length + ' VPN profiles as a portable .veilvpn.json file?\n\nWarning: The file contains unencrypted private keys. Transfer securely and delete after importing.')) {
      return;
    }
    window.location.href = '/api/export?id=all&format=bundle';
  };

  document.querySelectorAll('[data-close-modal]').forEach((btn) => {
    btn.onclick = () => { $(btn.getAttribute('data-close-modal')).hidden = true; };
  });

  document.querySelectorAll('.toggle-secret').forEach((btn) => {
    btn.onclick = () => {
      const inp = $(btn.getAttribute('data-target'));
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Hide' : 'Show';
    };
  });

  $('rt-port-mode').onchange = () => {
    $('rt-ports-box').hidden = $('rt-port-mode').value === 'DISABLED';
  };

  document.querySelectorAll('[data-add-port]').forEach((btn) => {
    btn.onclick = () => {
      const existing = splitCSV($('rt-ports').value);
      const additions = splitCSV(btn.getAttribute('data-add-port'));
      additions.forEach((a) => {
        if (!existing.includes(a)) existing.push(a);
      });
      $('rt-ports').value = existing.join(', ');
    };
  });

  $('btn-bypass-lan').onclick = () => {
    const existing = splitCSV($('rt-exc-cidrs').value);
    ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'].forEach((c) => {
      if (!existing.includes(c)) existing.push(c);
    });
    $('rt-exc-cidrs').value = existing.join(', ');
  };

  async function doKeygen(privInputId, pubRowId, pubCodeId) {
    try {
      const kp = await api('/api/keygen', { method: 'POST' });
      $(privInputId).value = kp.privateKey;
      $(pubCodeId).textContent = kp.publicKey;
      $(pubRowId).hidden = false;
      showToast('Generated fresh X25519 keypair');
    } catch (e) { showToast(e.message); }
  }
  $('btn-vt-keygen').onclick = () => doKeygen('vt-client-priv', 'vt-derived-pub-row', 'vt-derived-pub');
  $('btn-wg-keygen').onclick = () => doKeygen('wg-priv', 'wg-derived-pub-row', 'wg-derived-pub');

  $('editor-form').onsubmit = async (ev) => {
    ev.preventDefault();
    const errEl = $('editor-error');
    errEl.hidden = true;

    const type = $('ed-type').value;
    const swId = $('rt-switch-id').value.trim();
    const payload = {
      id: $('ed-id').value.trim() || undefined,
      name: $('ed-name').value.trim(),
      type,
      isDefault: $('ed-default').checked,
      routing: {
        appRoutingMode: (state.editingAndroidRouting && state.editingAndroidRouting.appRoutingMode) || 'ALL_APPS',
        selectedPackages: (state.editingAndroidRouting && state.editingAndroidRouting.selectedPackages) || [],
        includedCidrs: splitCSV($('rt-inc-cidrs').value),
        excludedCidrs: splitCSV($('rt-exc-cidrs').value),
        dnsRoutingMode: $('rt-dns-mode').value,
        customDnsServers: splitCSV($('rt-custom-dns').value),
        portRoutingMode: $('rt-port-mode').value,
        routedPorts: splitCSV($('rt-ports').value),
        autoDisableSsids: splitCSV($('rt-pause-ssids').value),
        autoDisableSubnets: splitCSV($('rt-pause-subnets').value),
        autoSwitchProfileId: swId || null,
        autoSwitchSsids: splitCSV($('rt-switch-ssids').value),
        autoSwitchSubnets: splitCSV($('rt-switch-subnets').value),
      },
    };
    if (type === 'VEIL_TLS') {
      payload.veilTls = {
        serverHost: $('vt-host').value.trim(),
        serverPort: parseInt($('vt-port').value, 10) || 443,
        sniHost: $('vt-sni').value.trim(),
        upgradePath: $('vt-path').value.trim() || '/api/v1/sync',
        tokenHeader: $('vt-th').value.trim() || 'X-Veil-Token',
        responseHeader: $('vt-rh').value.trim() || 'X-Veil-Session',
        serverPublicKey: $('vt-server-pub').value.trim(),
        clientPrivateKey: $('vt-client-priv').value.trim(),
        presharedKey: $('vt-psk').value.trim(),
        spkiPin: $('vt-pin').value.trim(),
        maxPadding: parseInt($('vt-pad').value, 10) || 0,
      };
    } else {
      payload.wireGuard = {
        privateKey: $('wg-priv').value.trim(),
        addresses: $('wg-addr').value.trim(),
        dns: $('wg-dns').value.trim(),
        mtu: parseInt($('wg-mtu').value, 10) || 1420,
        peerPublicKey: $('wg-peer-pub').value.trim(),
        presharedKey: $('wg-psk').value.trim(),
        endpoint: $('wg-endpoint').value.trim(),
        persistentKeepalive: parseInt($('wg-ka').value, 10) || 0,
      };
    }

    try {
      await api('/api/profiles', { method: 'POST', body: JSON.stringify(payload) });
      $('editor-modal').hidden = true;
      await refreshAll();
      showToast('Profile saved');
    } catch (e) {
      errEl.textContent = e.message;
      errEl.hidden = false;
    }
  };

  $('imp-file').onchange = async (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    if (file.size > 262144) {
      $('import-error').textContent = 'File exceeds 256 KB limit';
      $('import-error').hidden = false;
      return;
    }
    const baseName = file.name.replace(/\.(veilvpn\.json|json|conf|veiltls\.txt|txt)$/i, '');
    if (baseName) $('imp-name').value = baseName;
    $('imp-content').value = await file.text();
    $('import-error').hidden = true;
  };

  $('btn-do-import').onclick = async () => {
    const errEl = $('import-error');
    errEl.hidden = true;
    try {
      const res = await api('/api/import', {
        method: 'POST',
        body: JSON.stringify({
          name: $('imp-name').value.trim(),
          content: $('imp-content').value,
        }),
      });
      $('import-modal').hidden = true;
      await refreshAll();
      showToast('Imported ' + res.imported + ' profile' + (res.imported === 1 ? '' : 's'));
    } catch (e) {
      errEl.textContent = e.message;
      errEl.hidden = false;
    }
  };

  refreshAll().then(connectEventStream).catch((e) => showToast('Init failed: ' + e.message));
})();
