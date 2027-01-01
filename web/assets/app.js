(() => {
  "use strict";

  const state = {
    csrfToken: "",
    activeTab: "overview",
    liveLogs: true,
    pollTimer: null,
    overviewTimer: null,
    domains: [],
    clients: [],
    settings: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, type = "info") {
    const container = $("toast-container");
    const el = document.createElement("div");
    el.className = "toast " + type;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function formatTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function formatDateTime(iso) {
    if (!iso) return "暂无活动";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function formatUptime(sec) {
    const s = Math.max(0, Number(sec || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const rem = Math.floor(s % 60);
    if (d > 0) return `${d}天 ${h}小时 ${m}分`;
    if (h > 0) return `${h}小时 ${m}分`;
    if (m > 0) return `${m}分 ${rem}秒`;
    return `${rem}秒`;
  }

  async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({}, options.headers || {});
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    const resp = await fetch(path, {
      method,
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      credentials: "same-origin",
    });

    const ct = resp.headers.get("Content-Type") || "";
    const data = ct.includes("application/json") ? await resp.json() : await resp.text();
    if (resp.status === 401 && !path.startsWith("/api/v1/auth/")) {
      showAuthScreen(true);
      throw new Error((data && data.error) || "会话已过期，请重新登录");
    }
    if (!resp.ok) {
      const err = new Error((data && data.error) || `请求失败 (${resp.status})`);
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // --- 模态框辅助 ---
  function openModal(title, bodyHTML, footerButtons) {
    $("modal-title").textContent = title;
    $("modal-body").innerHTML = bodyHTML;
    const footer = $("modal-footer");
    footer.innerHTML = "";
    footerButtons.forEach((cfg) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn " + (cfg.className || "btn-secondary");
      btn.textContent = cfg.text;
      btn.addEventListener("click", () => cfg.onClick(closeModal));
      footer.appendChild(btn);
    });
    $("modal-backdrop").classList.remove("hidden");
  }

  function closeModal() {
    $("modal-backdrop").classList.add("hidden");
  }

  $("modal-close").addEventListener("click", closeModal);
  $("modal-backdrop").addEventListener("click", (e) => {
    if (e.target === $("modal-backdrop")) closeModal();
  });

  // --- 认证与启动 ---
  function showAuthScreen(initialized, build) {
    stopTimers();
    $("app-view").classList.add("hidden");
    $("auth-view").classList.remove("hidden");
    $("setup-error").classList.add("hidden");
    $("login-error").classList.add("hidden");

    if (build) {
      $("auth-version").textContent = `版本 ${build.version || "dev"} · 上游基线 sniproxy ${build.upstream_version || "v2.5.0"}`;
    }
    if (initialized) {
      $("auth-subtitle").textContent = "请输入管理员密码以管理隔离网关";
      $("auth-setup-form").classList.add("hidden");
      $("auth-login-form").classList.remove("hidden");
      setTimeout(() => $("login-password").focus(), 50);
    } else {
      $("auth-subtitle").textContent = "首次访问请先设置管理员密码";
      $("auth-login-form").classList.add("hidden");
      $("auth-setup-form").classList.remove("hidden");
      setTimeout(() => $("setup-password").focus(), 50);
    }
  }

  function showAppScreen() {
    $("auth-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    switchTab(state.activeTab || "overview");
    startTimers();
  }

  async function bootstrap() {
    try {
      const info = await api("/api/v1/auth/status");
      if (info.initialized && info.authenticated) {
        state.csrfToken = info.csrf_token || "";
        showAppScreen();
      } else {
        showAuthScreen(Boolean(info.initialized), info.build);
      }
    } catch (err) {
      showAuthScreen(true);
      $("login-error").textContent = err.message;
      $("login-error").classList.remove("hidden");
    }
  }

  $("auth-setup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const p1 = $("setup-password").value;
    const p2 = $("setup-password-confirm").value;
    const errEl = $("setup-error");
    errEl.classList.add("hidden");
    if (p1.length < 8) {
      errEl.textContent = "管理员密码长度至少需要 8 位";
      errEl.classList.remove("hidden");
      return;
    }
    if (p1 !== p2) {
      errEl.textContent = "两次输入的密码不一致";
      errEl.classList.remove("hidden");
      return;
    }
    try {
      const res = await api("/api/v1/auth/setup", { method: "POST", body: { password: p1 } });
      state.csrfToken = res.csrf_token || "";
      $("setup-password").value = "";
      $("setup-password-confirm").value = "";
      showToast("管理员密码初始化完成", "success");
      showAppScreen();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  $("auth-login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pwd = $("login-password").value;
    const errEl = $("login-error");
    errEl.classList.add("hidden");
    try {
      const res = await api("/api/v1/auth/login", { method: "POST", body: { password: pwd } });
      state.csrfToken = res.csrf_token || "";
      $("login-password").value = "";
      showAppScreen();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  async function doLogout() {
    try {
      await api("/api/v1/auth/logout", { method: "POST" });
    } catch (_) {
      // ignore
    }
    state.csrfToken = "";
    showAuthScreen(true);
    showToast("已安全退出登录");
  }

  $("btn-logout").addEventListener("click", doLogout);
  $("btn-logout-mobile").addEventListener("click", doLogout);

  // --- 导航切换与定时轮询 ---
  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".page").forEach((p) => p.classList.remove("active"));
    const target = $("page-" + tab);
    if (target) target.classList.add("active");

    document.querySelectorAll(".nav-item, .tab-item").forEach((el) => {
      el.classList.toggle("active", el.dataset.tab === tab);
    });

    if (tab === "overview") loadOverview();
    if (tab === "pending" && window.GWv1) window.GWv1.loadPending();
    if (tab === "domains") loadDomains();
    if (tab === "blacklist" && window.GWv1) window.GWv1.loadBlacklistTab();
    if (tab === "logs") loadLogs();
    if (tab === "clients") loadClients();
    if (tab === "settings") {
      loadSettings();
      if (window.GWv1) window.GWv1.loadConnectivity();
    }
  }

  document.querySelectorAll(".nav-item, .tab-item").forEach((el) => {
    el.addEventListener("click", () => switchTab(el.dataset.tab));
  });

  document.querySelectorAll("[data-jump]").forEach((el) => {
    el.addEventListener("click", () => {
      const target = el.dataset.jump;
      if (target === "logs-denied") {
        $("log-filter-category").value = "all";
        $("log-only-denied").checked = true;
        switchTab("logs");
      } else if (target === "logs-local") {
        $("log-filter-category").value = "local";
        $("log-only-denied").checked = false;
        switchTab("logs");
      } else {
        switchTab(target);
      }
    });
  });

  function startTimers() {
    stopTimers();
    state.pollTimer = setInterval(() => {
      if (state.activeTab === "logs" && state.liveLogs) {
        loadLogs(true);
      }
    }, 2000);
    state.overviewTimer = setInterval(() => {
      if (state.activeTab === "overview") {
        loadOverview(true);
      }
    }, 3000);
  }

  function stopTimers() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    if (state.overviewTimer) clearInterval(state.overviewTimer);
    state.pollTimer = null;
    state.overviewTimer = null;
  }

  function updateRestartBanner(required, fields) {
    const banner = $("restart-banner");
    if (required && Array.isArray(fields) && fields.length > 0) {
      $("restart-banner-fields").textContent = fields.join("、");
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }
  }

  // --- 1. 运行概览 ---
  async function loadOverview(silent = false) {
    try {
      const data = await api("/api/v1/overview");
      const st = data.stats;
      const sum = data.summary;
      const sys = data.system;

      updateRestartBanner(st.restart_required, st.pending_restart_fields);

      $("ov-meta").textContent = `网关地址 ${data.gateway_ipv4 || data.gateway_ipv6} · 上游 DNS ${data.upstream_dns} · 白名单 ${st.enabled_domains} 条 · 授权设备 ${st.enabled_clients} 台`;
      $("ov-uptime").textContent = formatUptime(st.uptime_seconds);
      $("ov-mode-detail").textContent = `严格白名单模式 · 策略版本 v${st.policy_version}`;
      $("ov-cpu").textContent = `${Number(sys.cpu_percent || 0).toFixed(1)}%`;
      $("ov-cpu-sub").textContent = `${sys.num_cpu} 核 · ${sys.num_goroutine} 协程`;
      $("ov-mem").textContent = `${Number(sys.memory_rss_mb || 0).toFixed(1)} MB`;
      $("ov-mem-sub").textContent = `Heap ${Number(sys.memory_heap_mb || 0).toFixed(1)} MB · Sys ${Number(sys.memory_sys_mb || 0).toFixed(1)} MB`;
      $("ov-active").textContent = String(st.active_total_conns || 0);
      $("ov-active-sub").textContent = `HTTP ${st.active_http_conns || 0} · HTTPS ${st.active_https_conns || 0}`;

      $("ov-dns-total").textContent = String(sum.dns_requests || 0);
      $("ov-dns-allow").textContent = String(sum.dns_allowed || 0);
      $("ov-dns-deny").textContent = String(sum.dns_denied || 0);
      $("ov-proxy-allow").textContent = String(sum.proxy_allowed || 0);
      $("ov-proxy-allow-sub").textContent = `HTTP ${st.http_allowed || 0} · HTTPS ${st.https_allowed || 0}`;
      $("ov-proxy-deny").textContent = String(sum.proxy_denied || 0);
      $("ov-proxy-deny-sub").textContent = `HTTP ${st.http_policy_denied || 0} · HTTPS ${st.https_policy_denied || 0}`;
      $("ov-upstream-fail").textContent = String(sum.upstream_failed || 0);
      $("ov-upstream-fail-sub").textContent = `HTTP ${st.http_upstream_failed || 0} · HTTPS ${st.https_upstream_failed || 0}`;

      const pendCnt = Number(sum.pending_count ?? st.pending_domain_count ?? 0);
      $("ov-pending-count").textContent = String(pendCnt);
      $("ov-blacklist-blocked").textContent = String(sum.blacklist_blocked ?? st.blacklist_blocked ?? 0);
      $("ov-blacklist-sub").textContent = `本地与订阅生效规则 ${st.enabled_blacklist_rules || 0} 条`;
      $("ov-local-responses").textContent = String(sum.local_responses ?? st.local_responses ?? 0);

      const navBadge = $("nav-pending-badge");
      if (navBadge) {
        navBadge.textContent = String(pendCnt);
        navBadge.classList.toggle("hidden", pendCnt <= 0);
      }
      const corruptBanner = $("corrupt-sub-banner");
      const corruptList = data.corrupt_subscriptions || [];
      if (corruptBanner) {
        if (corruptList.length > 0) {
          $("corrupt-sub-names").textContent = corruptList.join("、");
          corruptBanner.classList.remove("hidden");
        } else {
          corruptBanner.classList.add("hidden");
        }
      }

      renderOverviewLogs("ov-recent-all", data.recent_logs || [], false);
      renderOverviewLogs("ov-recent-denied", data.recent_denied || [], true);
    } catch (err) {
      if (!silent) showToast(err.message, "error");
    }
  }

  function renderOverviewLogs(tbodyId, rows, deniedMode) {
    const tbody = $(tbodyId);
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">${deniedMode ? "暂无拦截记录" : "暂无访问记录"}</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.slice(0, 8).map((r) => {
      if (deniedMode) {
        const actionBtn = r.can_quick_whitelist
          ? `<button class="btn btn-primary btn-xs js-quick-wl" data-domain="${esc(r.domain)}">一键加白</button>`
          : (r.already_whitelisted ? `<span class="badge badge-gray">已加白</span>` : `<span class="text-muted">—</span>`);
        return `<tr>
          <td class="mono">${esc(formatTime(r.timestamp))}</td>
          <td class="mono">${esc(r.client_ip || "—")}</td>
          <td class="mono col-ov-domain" title="${esc(r.domain || "")}">${esc(r.domain || "(空)")}</td>
          <td><span class="badge badge-deny">${esc(r.reason_text || r.reason)}</span></td>
          <td class="col-actions">${actionBtn}</td>
        </tr>`;
      }
      const badge = r.action === "local"
        ? `<span class="badge badge-blue">本地响应</span>`
        : (r.action === "allow"
          ? `<span class="badge badge-allow">放行</span>`
          : `<span class="badge badge-deny">拦截</span>`);
      return `<tr>
        <td class="mono">${esc(formatTime(r.timestamp))}</td>
        <td class="mono">${esc(r.client_ip || "—")}</td>
        <td class="mono col-ov-domain" title="${esc(r.domain || "")}">${esc(r.domain || "(空)")}</td>
        <td><span class="badge badge-gray">${esc((r.protocol || "").toUpperCase())}</span></td>
        <td class="col-actions">${badge}</td>
      </tr>`;
    }).join("");
    bindQuickWhitelistButtons(tbody);
  }

  $("btn-refresh-overview").addEventListener("click", () => loadOverview());

  // --- 2. 域名白名单 ---
  async function loadDomains() {
    try {
      const params = new URLSearchParams();
      const kw = $("domain-search").value.trim();
      const grp = $("domain-group-filter").value;
      const en = $("domain-enabled-filter").value;
      if (kw) params.set("keyword", kw);
      if (grp) params.set("group", grp);
      if (en) params.set("enabled", en);

      const data = await api("/api/v1/domains?" + params.toString());
      state.domains = data.items || [];
      $("domain-count-badge").textContent = `显示 ${state.domains.length} / 共 ${data.total} 条`;

      const sel = $("domain-group-filter");
      const curVal = sel.value;
      const groups = data.groups || [];
      sel.innerHTML = `<option value="">全部分组</option>` + groups.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join("");
      if (groups.includes(curVal)) sel.value = curVal;

      const tbody = $("domains-tbody");
      if (!state.domains.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">暂无匹配的域名白名单规则（空白名单将默认拒绝全部请求）</td></tr>`;
        return;
      }
      tbody.innerHTML = state.domains.map((d) => {
        const mtBadge = d.match_type === "wildcard"
          ? `<span class="badge badge-blue">通配符</span>`
          : `<span class="badge badge-gray">精确匹配</span>`;
        let conflictHTML = "";
        if (d.overridden_by_blacklist) {
          const srcs = (d.blacklist_rules || []).map((s) => `${s.pattern}（${s.source_name || s.source_id}）`).join("、");
          const label = d.full_override ? "被黑名单覆盖" : "部分子域被黑名单覆盖";
          conflictHTML = `<div class="conflict-tag" title="${esc(srcs)}"><span class="badge badge-orange">${label}</span> ${esc(srcs)}</div>`;
        }
        return `<tr>
          <td class="mono col-domain-rule"><strong>${esc(d.pattern)}</strong>${conflictHTML}</td>
          <td>${mtBadge}</td>
          <td>${d.group ? `<span class="badge badge-gray">${esc(d.group)}</span>` : `<span class="text-muted">—</span>`}</td>
          <td class="text-muted">${esc(d.note || "—")}</td>
          <td>
            <label class="switch-label">
              <input type="checkbox" class="js-domain-toggle" data-id="${esc(d.id)}" ${d.enabled ? "checked" : ""}>
              <span class="switch-ui"></span>
            </label>
          </td>
          <td class="col-actions">
            <div class="row-actions">
              <button class="btn btn-secondary btn-sm js-domain-edit" data-id="${esc(d.id)}">编辑</button>
              <button class="btn btn-danger-ghost btn-sm js-domain-del" data-id="${esc(d.id)}">删除</button>
            </div>
          </td>
        </tr>`;
      }).join("");

      tbody.querySelectorAll(".js-domain-toggle").forEach((el) => {
        el.addEventListener("change", async () => {
          const item = state.domains.find((x) => x.id === el.dataset.id);
          if (!item) return;
          try {
            await api("/api/v1/domains/" + encodeURIComponent(item.id), {
              method: "PUT",
              body: Object.assign({}, item, { enabled: el.checked }),
            });
            showToast(`已${el.checked ? "启用" : "禁用"} ${item.pattern}`, "success");
            loadDomains();
          } catch (err) {
            el.checked = !el.checked;
            showToast(err.message, "error");
          }
        });
      });

      tbody.querySelectorAll(".js-domain-edit").forEach((el) => {
        el.addEventListener("click", () => {
          const item = state.domains.find((x) => x.id === el.dataset.id);
          if (item) openDomainModal(item);
        });
      });

      tbody.querySelectorAll(".js-domain-del").forEach((el) => {
        el.addEventListener("click", () => {
          const item = state.domains.find((x) => x.id === el.dataset.id);
          if (!item) return;
          openModal("确认删除域名规则", `<p>确定要从白名单删除 <strong class="mono">${esc(item.pattern)}</strong> 吗？删除后立即生效并持久保存。</p>`, [
            { text: "取消", onClick: (close) => close() },
            {
              text: "确认删除",
              className: "btn-danger",
              onClick: async (close) => {
                try {
                  await api("/api/v1/domains/" + encodeURIComponent(item.id), { method: "DELETE" });
                  close();
                  showToast(`已删除 ${item.pattern}`, "success");
                  loadDomains();
                } catch (err) {
                  showToast(err.message, "error");
                }
              },
            },
          ]);
        });
      });
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function openDomainModal(existing = null) {
    const isEdit = Boolean(existing);
    const body = `
      <div class="field">
        <label for="m-dom-pattern">域名规则</label>
        <input id="m-dom-pattern" class="input mono" type="text" placeholder="例如 github.com 或 *.github.com" value="${esc(existing ? existing.pattern : "")}">
        <p class="field-hint">通配符必须以 *. 开头，严格按点号标签边界匹配（不会误匹配 evil-github.com）。</p>
      </div>
      <div class="field">
        <label for="m-dom-type">匹配方式</label>
        <select id="m-dom-type" class="select">
          <option value="exact" ${!existing || existing.match_type === "exact" ? "selected" : ""}>精确匹配（仅匹配当前域名）</option>
          <option value="wildcard" ${existing && existing.match_type === "wildcard" ? "selected" : ""}>通配符匹配（*.example.com）</option>
        </select>
      </div>
      <div class="field">
        <label for="m-dom-group">分组</label>
        <input id="m-dom-group" class="input" type="text" placeholder="例如 GitHub / PSN / 常用" value="${esc(existing ? existing.group : "")}">
      </div>
      <div class="field">
        <label for="m-dom-note">备注</label>
        <input id="m-dom-note" class="input" type="text" placeholder="用途说明" value="${esc(existing ? existing.note : "")}">
      </div>
      <label class="switch-label">
        <input id="m-dom-enabled" type="checkbox" ${!existing || existing.enabled ? "checked" : ""}>
        <span class="switch-ui"></span>
        <span>保存后立即启用</span>
      </label>
    `;
    openModal(isEdit ? "编辑域名规则" : "新增域名白名单", body, [
      { text: "取消", onClick: (close) => close() },
      {
        text: isEdit ? "保存修改" : "添加并生效",
        className: "btn-primary",
        onClick: async (close) => {
          const payload = {
            pattern: $("m-dom-pattern").value.trim(),
            match_type: $("m-dom-type").value,
            group: $("m-dom-group").value.trim(),
            note: $("m-dom-note").value.trim(),
            enabled: $("m-dom-enabled").checked,
          };
          try {
            if (isEdit) {
              await api("/api/v1/domains/" + encodeURIComponent(existing.id), { method: "PUT", body: payload });
              showToast(`已更新 ${payload.pattern}`, "success");
            } else {
              await api("/api/v1/domains", { method: "POST", body: payload });
              showToast(`已添加 ${payload.pattern}`, "success");
            }
            close();
            loadDomains();
          } catch (err) {
            showToast(err.message, "error");
          }
        },
      },
    ]);

    $("m-dom-pattern").addEventListener("input", (e) => {
      const v = e.target.value.trim();
      if (v.startsWith("*.")) $("m-dom-type").value = "wildcard";
    });
  }

  $("btn-domain-add").addEventListener("click", () => openDomainModal());
  $("btn-domain-import").addEventListener("click", () => {
    const body = `
      <div class="field">
        <label for="m-import-group">默认分组（可选）</label>
        <input id="m-import-group" class="input" type="text" placeholder="例如 批量导入">
      </div>
      <div class="field">
        <label for="m-import-text">规则列表（支持每行一条域名、CSV 或 JSON 数组）</label>
        <textarea id="m-import-text" class="textarea mono" rows="7" placeholder="github.com&#10;*.githubusercontent.com&#10;api.example.com,exact,示例分组,备注"></textarea>
      </div>
    `;
    openModal("批量导入域名白名单", body, [
      { text: "取消", onClick: (close) => close() },
      {
        text: "导入并生效",
        className: "btn-primary",
        onClick: async (close) => {
          try {
            const res = await api("/api/v1/domains/import", {
              method: "POST",
              body: {
                text: $("m-import-text").value,
                group: $("m-import-group").value.trim(),
              },
            });
            close();
            showToast(`导入成功：新增 ${res.added} 条，跳过重复 ${res.skipped} 条`, "success");
            loadDomains();
          } catch (err) {
            showToast(err.message, "error");
          }
        },
      },
    ]);
  });

  $("btn-domain-export-json").addEventListener("click", () => {
    window.location.href = "/api/v1/domains/export?format=json";
  });
  $("btn-domain-export-txt").addEventListener("click", () => {
    window.location.href = "/api/v1/domains/export?format=txt";
  });
  $("domain-search").addEventListener("input", () => loadDomains());
  $("domain-group-filter").addEventListener("change", () => loadDomains());
  $("domain-enabled-filter").addEventListener("change", () => loadDomains());

  // --- 3. 访问日志（重点功能）---
  async function loadLogs(silent = false) {
    try {
      const params = new URLSearchParams();
      const cat = $("log-filter-category") ? $("log-filter-category").value : "all";
      const hideBlk = $("log-hide-blacklist") ? $("log-hide-blacklist").checked : true;
      const clientIP = $("log-filter-client").value.trim();
      const domain = $("log-filter-domain").value.trim();
      const proto = $("log-filter-proto").value;
      const onlyDenied = $("log-only-denied").checked;
      const aggregate = $("log-aggregate").checked;

      if (cat && cat !== "all") params.set("category", cat);
      params.set("hide_blacklist", hideBlk ? "true" : "false");
      if (clientIP) params.set("client_ip", clientIP);
      if (domain) params.set("domain", domain);
      if (proto) params.set("protocol", proto);
      if (onlyDenied) params.set("only_denied", "true");
      if (aggregate) params.set("aggregate", "true");
      params.set("limit", "300");

      const data = await api("/api/v1/logs?" + params.toString());
      $("log-total-pill").textContent = `缓冲共 ${data.total_logs} 条`;

      const thead = $("logs-thead");
      const tbody = $("logs-tbody");
      const mobileList = $("logs-mobile-list");
      const items = data.items || [];

      if (data.aggregated) {
        thead.innerHTML = `<tr>
          <th>请求域名</th>
          <th>总次数（放行 / 拦截）</th>
          <th>涉及协议</th>
          <th>最近设备</th>
          <th>最近时间</th>
          <th>最近原因</th>
          <th class="col-actions">操作</th>
        </tr>`;
        if (!items.length) {
          tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">暂无匹配的合并记录</td></tr>`;
          mobileList.innerHTML = `<div class="log-mcard-empty">暂无匹配的合并记录</div>`;
          return;
        }
        tbody.innerHTML = items.map((r) => {
          const opBtn = r.is_blacklisted
            ? `<span class="badge badge-deny">黑名单禁止加白</span>`
            : (r.can_quick_whitelist
              ? `<button class="btn btn-primary btn-xs js-quick-wl" data-domain="${esc(r.domain)}">一键加白</button>`
              : (r.already_whitelisted ? `<span class="badge badge-allow">已在白名单</span>` : `<span class="text-muted">—</span>`));
          return `<tr>
            <td class="mono" title="${esc(r.domain)}"><strong>${esc(r.domain)}</strong></td>
            <td><strong>${r.total_count}</strong> <span class="text-muted">(</span><span class="text-green">${r.allowed_count}</span> / <span class="text-red">${r.denied_count}</span><span class="text-muted">)</span></td>
            <td>${(r.protocols || []).map((p) => `<span class="badge badge-gray">${esc(p.toUpperCase())}</span>`).join(" ")}</td>
            <td class="mono">${esc(r.last_client_ip || "—")}</td>
            <td class="mono">${esc(formatTime(r.last_seen))}</td>
            <td><span class="badge ${r.last_action === "local" ? "badge-blue" : (r.last_action === "allow" ? "badge-allow" : "badge-deny")}">${esc(r.last_reason_text || r.last_reason)}</span></td>
            <td class="col-actions">${opBtn}</td>
          </tr>`;
        }).join("");

        mobileList.innerHTML = items.map((r) => {
          const opBtn = r.is_blacklisted
            ? `<span class="badge badge-deny">黑名单禁止加白</span>`
            : (r.can_quick_whitelist
              ? `<button class="btn btn-primary btn-xs js-quick-wl" data-domain="${esc(r.domain)}">一键加白</button>`
              : (r.already_whitelisted ? `<span class="badge badge-allow">已在白名单</span>` : ``));
          const protos = (r.protocols || []).map((p) => `<span class="badge badge-gray">${esc(p.toUpperCase())}</span>`).join(" ");
          return `<div class="log-mcard">
            <div class="log-mcard-top">
              <div class="log-mcard-domain">${esc(r.domain)}</div>
              <span class="badge ${r.last_action === "allow" ? "badge-allow" : "badge-deny"}">共 ${r.total_count} 次</span>
            </div>
            <div class="log-mcard-reason">
              <span class="badge ${r.last_action === "allow" ? "badge-allow" : "badge-deny"}">${esc(r.last_reason_text || r.last_reason)}</span>
              ${protos}
            </div>
            <div class="log-mcard-meta">
              <span class="mono">${esc(r.last_client_ip || "—")}</span>
              <span>·</span>
              <span class="mono">${esc(formatTime(r.last_seen))}</span>
            </div>
            <div class="log-mcard-foot">
              <div class="log-mcard-stat">放行 <b class="text-green">${r.allowed_count}</b> · 拦截 <b class="text-red">${r.denied_count}</b></div>
              ${opBtn}
            </div>
          </div>`;
        }).join("");
      } else {
        thead.innerHTML = `<tr>
          <th>时间</th>
          <th>设备 IP</th>
          <th>请求域名</th>
          <th>协议</th>
          <th>结果</th>
          <th>具体原因</th>
          <th class="col-actions">操作</th>
        </tr>`;
        if (!items.length) {
          tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">暂无匹配的访问日志</td></tr>`;
          mobileList.innerHTML = `<div class="log-mcard-empty">暂无匹配的访问日志</div>`;
          return;
        }
        tbody.innerHTML = items.map((r) => {
          const actionBadge = r.action === "local"
            ? `<span class="badge badge-blue">本地响应</span>`
            : (r.action === "allow"
              ? `<span class="badge badge-allow">放行</span>`
              : `<span class="badge badge-deny">拦截</span>`);
          const protoLabel = r.query_type ? `${(r.protocol || "").toUpperCase()} ${r.query_type}` : (r.protocol || "").toUpperCase();
          const opBtn = r.is_blacklisted
            ? `<span class="badge badge-deny" title="黑名单命中禁止直接加白">黑名单禁止加白</span>`
            : (r.can_quick_whitelist
              ? `<button class="btn btn-primary btn-xs js-quick-wl" data-domain="${esc(r.domain)}">一键加白</button>`
              : (r.already_whitelisted ? `<span class="badge badge-gray">已加白</span>` : `<span class="text-muted">—</span>`));
          return `<tr>
            <td class="mono">${esc(formatTime(r.timestamp))}</td>
            <td class="mono">${esc(r.client_ip || "—")}</td>
            <td class="mono" title="${esc(r.domain || "")}"><strong>${esc(r.domain || "(空)")}</strong></td>
            <td><span class="badge badge-gray">${esc(protoLabel)}</span></td>
            <td>${actionBadge}</td>
            <td><span title="${esc(r.detail || "")}">${esc(r.reason_text || r.reason)}</span></td>
            <td class="col-actions">${opBtn}</td>
          </tr>`;
        }).join("");

        mobileList.innerHTML = items.map((r) => {
          const actionBadge = r.action === "local"
            ? `<span class="badge badge-blue">本地响应</span>`
            : (r.action === "allow"
              ? `<span class="badge badge-allow">放行</span>`
              : `<span class="badge badge-deny">拦截</span>`);
          const reasonCls = r.action === "local" ? "badge-blue" : (r.action === "allow" ? "badge-allow" : "badge-deny");
          const protoLabel = r.query_type ? `${(r.protocol || "").toUpperCase()} ${r.query_type}` : (r.protocol || "").toUpperCase();
          const opBtn = r.is_blacklisted
            ? `<span class="badge badge-deny">黑名单禁止加白</span>`
            : (r.can_quick_whitelist
              ? `<button class="btn btn-primary btn-xs js-quick-wl" data-domain="${esc(r.domain)}">一键加白</button>`
              : (r.already_whitelisted ? `<span class="badge badge-gray">已加白</span>` : ``));
          const footer = opBtn
            ? `<div class="log-mcard-foot"><span class="log-mcard-stat">${r.is_blacklisted ? "请先解除黑名单后再授权" : (r.can_quick_whitelist ? "支持精确匹配一键放行" : "已在域名白名单")}</span>${opBtn}</div>`
            : "";
          return `<div class="log-mcard">
            <div class="log-mcard-top">
              <div class="log-mcard-domain">${esc(r.domain || "(空)")}</div>
              ${actionBadge}
            </div>
            <div class="log-mcard-reason">
              <span class="badge ${reasonCls}">${esc(r.reason_text || r.reason)}</span>
              <span class="badge badge-gray">${esc(protoLabel)}</span>
            </div>
            <div class="log-mcard-meta">
              <span class="mono">${esc(r.client_ip || "—")}</span>
              <span>·</span>
              <span class="mono">${esc(formatTime(r.timestamp))}</span>
            </div>
            ${footer}
          </div>`;
        }).join("");
      }
      bindQuickWhitelistButtons(tbody);
      bindQuickWhitelistButtons(mobileList);
    } catch (err) {
      if (!silent) showToast(err.message, "error");
    }
  }

  function bindQuickWhitelistButtons(root) {
    root.querySelectorAll(".js-quick-wl").forEach((btn) => {
      btn.addEventListener("click", () => {
        const domain = btn.dataset.domain;
        const body = `
          <p>确认将以下域名加入严格白名单？</p>
          <div class="info-item"><div class="k">目标域名</div><div class="v mono">${esc(domain)}</div></div>
          <p class="field-hint">安全策略：一键加白默认且仅使用<strong>精确匹配（exact）</strong>，绝不自动扩大为通配符授权范围。确认后立即生效并持久保存。</p>
        `;
        openModal("确认一键精确加白", body, [
          { text: "取消", onClick: (close) => close() },
          {
            text: "确认精确加白",
            className: "btn-primary",
            onClick: async (close) => {
              try {
                const res = await api("/api/v1/logs/whitelist", {
                  method: "POST",
                  body: { domain },
                });
                close();
                showToast(res.message || `已将 ${domain} 精确加入白名单`, "success");
                if (state.activeTab === "logs") loadLogs();
                if (state.activeTab === "overview") loadOverview();
              } catch (err) {
                showToast(err.message, "error");
              }
            },
          },
        ]);
      });
    });
  }

  $("btn-logs-toggle-live").addEventListener("click", () => {
    state.liveLogs = !state.liveLogs;
    $("live-label").textContent = state.liveLogs ? "暂停刷新" : "恢复刷新";
    $("live-dot").className = "dot " + (state.liveLogs ? "live" : "paused");
    showToast(state.liveLogs ? "已恢复访问日志实时刷新" : "已暂停访问日志自动刷新");
  });
  $("btn-logs-refresh").addEventListener("click", () => loadLogs());
  $("btn-logs-clear").addEventListener("click", () => {
    openModal("确认清空访问日志", `<p>确定要清空当前缓存与滚动文件中的全部访问日志吗？此操作不可撤销。</p>`, [
      { text: "取消", onClick: (close) => close() },
      {
        text: "确认清空",
        className: "btn-danger",
        onClick: async (close) => {
          try {
            await api("/api/v1/logs", { method: "DELETE" });
            close();
            showToast("访问日志已清空", "success");
            loadLogs();
          } catch (err) {
            showToast(err.message, "error");
          }
        },
      },
    ]);
  });
  ["log-filter-client", "log-filter-domain"].forEach((id) => $(id).addEventListener("input", () => loadLogs()));
  ["log-filter-category", "log-hide-blacklist", "log-filter-proto", "log-only-denied", "log-aggregate"].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener("change", () => loadLogs());
  });

  // --- 4. 客户端管理 ---
  async function loadClients() {
    try {
      const data = await api("/api/v1/clients");
      state.clients = data.items || [];
      const tbody = $("clients-tbody");
      if (!state.clients.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">暂无授权客户端（客户端白名单为空将拒绝所有设备）</td></tr>`;
        return;
      }
      tbody.innerHTML = state.clients.map((c) => `<tr>
        <td class="col-client-name"><strong>${esc(c.name || "未命名设备")}</strong></td>
        <td class="mono col-client-cidr">${esc(c.cidr)}</td>
        <td class="text-muted col-client-note">${esc(c.note || "—")}</td>
        <td class="mono col-client-time">${esc(formatDateTime(c.last_seen))}</td>
        <td class="col-client-stats"><strong>${c.total_requests || 0}</strong> <span class="text-muted">(</span><span class="text-green">${c.allowed_requests || 0}</span> / <span class="text-red">${c.denied_requests || 0}</span><span class="text-muted">)</span></td>
        <td>
          <label class="switch-label">
            <input type="checkbox" class="js-client-toggle" data-id="${esc(c.id)}" ${c.enabled ? "checked" : ""}>
            <span class="switch-ui"></span>
          </label>
        </td>
        <td class="col-actions">
          <div class="row-actions">
            <button class="btn btn-secondary btn-sm js-client-edit" data-id="${esc(c.id)}">编辑</button>
            <button class="btn btn-danger-ghost btn-sm js-client-del" data-id="${esc(c.id)}">删除</button>
          </div>
        </td>
      </tr>`).join("");

      tbody.querySelectorAll(".js-client-toggle").forEach((el) => {
        el.addEventListener("change", async () => {
          const item = state.clients.find((x) => x.id === el.dataset.id);
          if (!item) return;
          try {
            await api("/api/v1/clients/" + encodeURIComponent(item.id), {
              method: "PUT",
              body: { cidr: item.cidr, name: item.name, note: item.note, enabled: el.checked },
            });
            showToast(`已${el.checked ? "启用" : "禁用"} ${item.name || item.cidr}`, "success");
            loadClients();
          } catch (err) {
            el.checked = !el.checked;
            showToast(err.message, "error");
          }
        });
      });

      tbody.querySelectorAll(".js-client-edit").forEach((el) => {
        el.addEventListener("click", () => {
          const item = state.clients.find((x) => x.id === el.dataset.id);
          if (item) openClientModal(item);
        });
      });

      tbody.querySelectorAll(".js-client-del").forEach((el) => {
        el.addEventListener("click", () => {
          const item = state.clients.find((x) => x.id === el.dataset.id);
          if (!item) return;
          openModal("确认删除客户端", `<p>确定要移除授权设备 <strong>${esc(item.name || item.cidr)}</strong>（<span class="mono">${esc(item.cidr)}</span>）吗？移除后该设备将立即被拒绝访问。</p>`, [
            { text: "取消", onClick: (close) => close() },
            {
              text: "确认删除",
              className: "btn-danger",
              onClick: async (close) => {
                try {
                  await api("/api/v1/clients/" + encodeURIComponent(item.id), { method: "DELETE" });
                  close();
                  showToast("客户端已移除", "success");
                  loadClients();
                } catch (err) {
                  showToast(err.message, "error");
                }
              },
            },
          ]);
        });
      });
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function openClientModal(existing = null) {
    const isEdit = Boolean(existing);
    const body = `
      <div class="field">
        <label for="m-cli-name">设备名称</label>
        <input id="m-cli-name" class="input" type="text" placeholder="例如 客厅 PS5" value="${esc(existing ? existing.name : "")}">
      </div>
      <div class="field">
        <label for="m-cli-cidr">设备 IP 或 CIDR</label>
        <input id="m-cli-cidr" class="input mono" type="text" placeholder="例如 192.168.1.99 或 192.168.1.0/24" value="${esc(existing ? existing.cidr : "")}">
      </div>
      <div class="field">
        <label for="m-cli-note">备注</label>
        <input id="m-cli-note" class="input" type="text" placeholder="可选备注" value="${esc(existing ? existing.note : "")}">
      </div>
      <label class="switch-label">
        <input id="m-cli-enabled" type="checkbox" ${!existing || existing.enabled ? "checked" : ""}>
        <span class="switch-ui"></span>
        <span>启用授权</span>
      </label>
    `;
    openModal(isEdit ? "编辑客户端设备" : "新增客户端设备", body, [
      { text: "取消", onClick: (close) => close() },
      {
        text: isEdit ? "保存修改" : "添加并生效",
        className: "btn-primary",
        onClick: async (close) => {
          const payload = {
            name: $("m-cli-name").value.trim(),
            cidr: $("m-cli-cidr").value.trim(),
            note: $("m-cli-note").value.trim(),
            enabled: $("m-cli-enabled").checked,
          };
          try {
            if (isEdit) {
              await api("/api/v1/clients/" + encodeURIComponent(existing.id), { method: "PUT", body: payload });
              showToast("客户端已更新", "success");
            } else {
              await api("/api/v1/clients", { method: "POST", body: payload });
              showToast("客户端已添加并即时生效", "success");
            }
            close();
            loadClients();
          } catch (err) {
            showToast(err.message, "error");
          }
        },
      },
    ]);
  }

  $("btn-client-add").addEventListener("click", () => openClientModal());

  // --- 5. 系统设置 ---
  async function loadSettings() {
    try {
      const data = await api("/api/v1/settings");
      state.settings = data;
      updateRestartBanner(data.restart_required, data.pending_restart_fields);

      $("set-upstream-dns").value = data.network.upstream_dns || "";
      $("set-upstream-socks5").value = data.network.upstream_socks5 || "";
      $("set-dns-over-socks5").checked = Boolean(data.network.upstream_dns_over_socks5);
      $("set-reject-rcode").value = data.dns.reject_rcode || "NXDOMAIN";
      $("set-ip-mode").value = data.network.ip_mode || "ipv4_only";
      $("set-gateway-ipv4").value = data.network.gateway_ipv4 || "";
      $("set-gateway-ipv6").value = data.network.gateway_ipv6 || "";
      $("set-answer-ttl").value = data.dns.answer_ttl || 60;
      $("set-suppress-quic").checked = data.dns.suppress_quic_dns !== false;

      $("set-log-level").value = data.logging.level || "info";
      $("set-retention-days").value = data.logging.retention_days ?? 7;
      $("set-max-entries").value = data.logging.max_entries || 10000;
      $("set-max-file-mb").value = data.logging.max_file_mb || 10;
      $("set-log-file").value = data.logging.access_log_file || "";

      $("set-mgmt-bind").value = data.management.bind || "192.168.1.53:8088";
      $("set-session-ttl").value = data.management.session_ttl_hours || 12;
      $("set-mgmt-allowed").value = (data.management.allowed_cidrs || []).join("\n");

      const b = data.build || {};
      $("version-info-grid").innerHTML = `
        <div class="info-item"><div class="k">当前版本</div><div class="v mono">${esc(b.version || "v0.1.0-test")}</div></div>
        <div class="info-item"><div class="k">构建提交</div><div class="v mono">${esc(b.commit || "unknown")}</div></div>
        <div class="info-item"><div class="k">上游基线版本</div><div class="v mono">${esc(b.upstream_version || "v2.5.0")}</div></div>
        <div class="info-item"><div class="k">上游提交 SHA</div><div class="v mono">${esc((b.upstream_commit || "").slice(0, 12))}</div></div>
        <div class="info-item"><div class="k">代理监听（DNS/HTTP/HTTPS）</div><div class="v mono">${esc(data.network.bind_dns_udp || "—")} · ${esc(data.network.bind_http || "—")} · ${esc(data.network.bind_https || "—")}</div></div>
        <div class="info-item"><div class="k">运行模式</div><div class="v">严格白名单 · Fail-Closed</div></div>
      `;
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function collectSettingsPayload(confirmRestartSave = false) {
    const allowedLines = $("set-mgmt-allowed").value
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    return {
      upstream_dns: $("set-upstream-dns").value.trim(),
      upstream_socks5: $("set-upstream-socks5").value.trim(),
      upstream_dns_over_socks5: $("set-dns-over-socks5").checked,
      reject_rcode: $("set-reject-rcode").value,
      ip_mode: $("set-ip-mode").value,
      gateway_ipv4: $("set-gateway-ipv4").value.trim(),
      gateway_ipv6: $("set-gateway-ipv6").value.trim(),
      answer_ttl: Number($("set-answer-ttl").value || 60),
      suppress_quic_dns: $("set-suppress-quic").checked,
      log_level: $("set-log-level").value,
      retention_days: Number($("set-retention-days").value || 0),
      max_entries: Number($("set-max-entries").value || 10000),
      max_file_mb: Number($("set-max-file-mb").value || 10),
      access_log_file: $("set-log-file").value.trim(),
      management_bind: $("set-mgmt-bind").value.trim(),
      management_allowed_cidrs: allowedLines,
      session_ttl_hours: Number($("set-session-ttl").value || 12),
      confirm_restart_save: confirmRestartSave,
    };
  }

  $("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/settings", {
        method: "PUT",
        body: collectSettingsPayload(false),
      });
      showToast(res.message || "系统设置已生效", "success");
      loadSettings();
    } catch (err) {
      if (err.status === 409 && err.data && err.data.restart_required) {
        const fields = (err.data.fields || []).join("、");
        openModal(
          "需要重启容器后生效",
          `<p>您修改了以下必须重启容器才能生效的配置项：</p>
           <div class="info-item"><div class="k">需重启字段</div><div class="v mono">${esc(fields)}</div></div>
           <p class="field-hint">为避免产生假生效状态，当前运行中的服务不会热切换这些参数。确认后将安全写入磁盘，请稍后重启容器使之生效。</p>`,
          [
            { text: "取消", onClick: (close) => close() },
            {
              text: "确认写入磁盘（重启后生效）",
              className: "btn-primary",
              onClick: async (close) => {
                try {
                  const res2 = await api("/api/v1/settings", {
                    method: "PUT",
                    body: collectSettingsPayload(true),
                  });
                  close();
                  showToast(res2.message || "已保存至磁盘，请重启容器", "success");
                  loadSettings();
                } catch (e2) {
                  showToast(e2.message, "error");
                }
              },
            },
          ]
        );
        return;
      }
      showToast(err.message, "error");
    }
  });

  $("password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const oldPwd = $("pwd-old").value;
    const newPwd = $("pwd-new").value;
    const confirmPwd = $("pwd-confirm").value;
    if (newPwd !== confirmPwd) {
      showToast("两次输入的新密码不一致", "error");
      return;
    }
    try {
      const res = await api("/api/v1/auth/password", {
        method: "PUT",
        body: { old_password: oldPwd, new_password: newPwd },
      });
      if (res.csrf_token) state.csrfToken = res.csrf_token;
      $("pwd-old").value = "";
      $("pwd-new").value = "";
      $("pwd-confirm").value = "";
      showToast(res.message || "管理员密码已更新", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("btn-backup-export").addEventListener("click", () => {
    window.location.href = "/api/v1/backup/export";
  });

  $("backup-file-input").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const text = await f.text();
    $("backup-yaml-text").value = text;
    e.target.value = "";
    showToast(`已读取文件 ${f.name}，点击“校验并恢复配置”应用`);
  });

  $("btn-backup-restore").addEventListener("click", async () => {
    const yamlText = $("backup-yaml-text").value.trim();
    if (!yamlText) {
      showToast("请先选择备份文件或粘贴 YAML 配置", "error");
      return;
    }
    try {
      const res = await api("/api/v1/backup/restore", {
        method: "POST",
        body: { yaml: yamlText, confirm_restart_save: false },
      });
      showToast(res.message || "配置已恢复并生效", "success");
      loadSettings();
    } catch (err) {
      if (err.status === 409 && err.data && err.data.restart_required) {
        const fields = (err.data.fields || []).join("、");
        openModal(
          "恢复的备份包含需重启项",
          `<p>备份配置中以下字段与当前运行态不同，需重启容器后生效：</p>
           <div class="info-item"><div class="k">需重启字段</div><div class="v mono">${esc(fields)}</div></div>`,
          [
            { text: "取消", onClick: (close) => close() },
            {
              text: "确认写入磁盘",
              className: "btn-primary",
              onClick: async (close) => {
                try {
                  const res2 = await api("/api/v1/backup/restore", {
                    method: "POST",
                    body: { yaml: yamlText, confirm_restart_save: true },
                  });
                  close();
                  showToast(res2.message || "备份已写入磁盘，请重启容器", "success");
                  loadSettings();
                } catch (e2) {
                  showToast(e2.message, "error");
                }
              },
            },
          ]
        );
        return;
      }
      showToast(err.message, "error");
    }
  });

  window.GWCore = { $, esc, api, showToast, openModal, closeModal, formatTime, formatDateTime, loadOverview };
  bootstrap();
})();
