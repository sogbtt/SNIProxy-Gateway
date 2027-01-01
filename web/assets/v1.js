(() => {
  "use strict";

  const C = window.GWCore;
  if (!C) return;
  const { $, esc, api, showToast, openModal, formatTime, formatDateTime, loadOverview } = C;
  const hasValidTime = (iso) => Boolean(iso && !String(iso).startsWith("0001-01-01"));

  let blkSubTab = "local";
  let localBlkItems = [];
  let subItems = [];

  // ==================== 待授权域名 ====================
  async function loadPending() {
    try {
      const p = new URLSearchParams();
      const kw = ($("pending-search").value || "").trim();
      const cli = ($("pending-client").value || "").trim();
      const proto = $("pending-proto").value || "";
      if (kw) p.set("keyword", kw);
      if (cli) p.set("client_ip", cli);
      if (proto) p.set("protocol", proto);

      const data = await api("/api/v1/pending?" + p.toString());
      const items = data.items || [];
      $("pending-count-pill").textContent = `共 ${items.length} 个域名`;
      const navBadge = $("nav-pending-badge");
      if (navBadge) {
        navBadge.textContent = String(items.length);
        navBadge.classList.toggle("hidden", items.length <= 0);
      }

      const tbody = $("pending-tbody");
      const mlist = $("pending-mobile-list");
      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">当前没有等待授权的未知域名</td></tr>`;
        mlist.innerHTML = `<div class="log-mcard-empty">当前没有等待授权的未知域名</div>`;
        return;
      }

      tbody.innerHTML = items.map((r) => `<tr>
        <td class="mono"><strong>${esc(r.domain)}</strong></td>
        <td class="mono">${esc((r.clients || []).join(", ") || r.last_client_ip || "—")}</td>
        <td>${(r.protocols || []).map((x) => `<span class="badge badge-gray">${esc(x.toUpperCase())}</span>`).join(" ")}</td>
        <td><strong>${r.count}</strong></td>
        <td class="mono">${esc(formatTime(r.first_seen))}</td>
        <td class="mono">${esc(formatTime(r.last_seen))}</td>
        <td class="col-actions">
          <div class="row-actions">
            <button class="btn btn-primary btn-xs js-pend-allow" data-domain="${esc(r.domain)}">加入白名单</button>
            <button class="btn btn-danger-ghost btn-xs js-pend-block" data-domain="${esc(r.domain)}">加入黑名单</button>
          </div>
        </td>
      </tr>`).join("");

      mlist.innerHTML = items.map((r) => `<div class="log-mcard">
        <div class="log-mcard-top">
          <div class="log-mcard-domain">${esc(r.domain)}</div>
          <span class="badge badge-orange">${r.count} 次</span>
        </div>
        <div class="log-mcard-meta">
          ${(r.protocols || []).map((x) => `<span class="badge badge-gray">${esc(x.toUpperCase())}</span>`).join(" ")}
          <span class="mono">${esc((r.clients || []).join(", ") || "—")}</span>
        </div>
        <div class="log-mcard-meta">
          <span>首次 ${esc(formatTime(r.first_seen))}</span>
          <span>·</span>
          <span>最近 ${esc(formatTime(r.last_seen))}</span>
        </div>
        <div class="log-mcard-foot">
          <button class="btn btn-primary btn-xs js-pend-allow" data-domain="${esc(r.domain)}">加入白名单</button>
          <button class="btn btn-danger-ghost btn-xs js-pend-block" data-domain="${esc(r.domain)}">加入黑名单</button>
        </div>
      </div>`).join("");

      const bind = (root) => {
        root.querySelectorAll(".js-pend-allow").forEach((btn) => {
          btn.addEventListener("click", () => {
            const domain = btn.dataset.domain;
            openModal("确认精确加入白名单", `<p>将 <strong class="mono">${esc(domain)}</strong> 按<strong>精确匹配</strong>加入白名单？不会扩大为根域名或通配符。</p>`, [
              { text: "取消", onClick: (close) => close() },
              {
                text: "确认加白",
                className: "btn-primary",
                onClick: async (close) => {
                  try {
                    const res = await api("/api/v1/pending/whitelist", { method: "POST", body: { domain } });
                    close();
                    showToast(res.message || "已加入白名单", "success");
                    loadPending();
                    loadOverview(true);
                  } catch (err) {
                    showToast(err.message, "error");
                  }
                },
              },
            ]);
          });
        });
        root.querySelectorAll(".js-pend-block").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const domain = btn.dataset.domain;
            try {
              const res = await api("/api/v1/pending/blacklist", { method: "POST", body: { domain } });
              showToast(res.message || "已加入本地黑名单", "success");
              loadPending();
              loadOverview(true);
            } catch (err) {
              showToast(err.message, "error");
            }
          });
        });
      };
      bind(tbody);
      bind(mlist);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  $("btn-pending-refresh")?.addEventListener("click", loadPending);
  ["pending-search", "pending-client"].forEach((id) => $(id)?.addEventListener("input", loadPending));
  $("pending-proto")?.addEventListener("change", loadPending);

  // ==================== 域名黑名单（本地规则 + 远程订阅） ====================
  document.querySelectorAll("[data-blktab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      blkSubTab = btn.dataset.blktab;
      document.querySelectorAll("[data-blktab]").forEach((b) => b.classList.toggle("active", b.dataset.blktab === blkSubTab));
      $("blk-panel-local").classList.toggle("hidden", blkSubTab !== "local");
      $("blk-panel-subs").classList.toggle("hidden", blkSubTab !== "subs");
      $("blacklist-local-actions").classList.toggle("hidden", blkSubTab !== "local");
      $("blacklist-sub-actions").classList.toggle("hidden", blkSubTab !== "subs");
      loadBlacklistTab();
    });
  });

  function loadBlacklistTab() {
    if (blkSubTab === "subs") loadSubscriptions();
    else loadBlacklistLocal();
  }

  async function loadBlacklistLocal() {
    try {
      const p = new URLSearchParams();
      const kw = ($("blk-search").value || "").trim();
      const en = $("blk-enabled-filter").value || "";
      if (kw) p.set("keyword", kw);
      if (en) p.set("enabled", en);

      const data = await api("/api/v1/blacklist?" + p.toString());
      localBlkItems = data.items || [];
      $("blk-count-badge").textContent = `显示 ${localBlkItems.length} / 共 ${data.total} 条`;

      const tbody = $("blk-tbody");
      const mlist = $("blk-mobile-list");
      if (!localBlkItems.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">暂无匹配的本地黑名单规则</td></tr>`;
        mlist.innerHTML = `<div class="log-mcard-empty">暂无匹配的本地黑名单规则</div>`;
      } else {
        tbody.innerHTML = localBlkItems.map((b) => {
          const mtBadge = b.match_type === "wildcard"
            ? `<span class="badge badge-blue">通配符</span>`
            : `<span class="badge badge-gray">精确匹配</span>`;
          return `<tr>
            <td><input type="checkbox" class="js-blk-chk" data-id="${esc(b.id)}"></td>
            <td class="mono"><strong>${esc(b.pattern)}</strong></td>
            <td>${mtBadge}</td>
            <td class="text-muted">${esc(b.note || "—")}</td>
            <td><strong>${b.hit_count || 0}</strong></td>
            <td class="mono">${hasValidTime(b.last_hit_at) ? esc(formatDateTime(b.last_hit_at)) : "—"}</td>
            <td>
              <label class="switch-label">
                <input type="checkbox" class="js-blk-toggle" data-id="${esc(b.id)}" ${b.enabled ? "checked" : ""}>
                <span class="switch-ui"></span>
              </label>
            </td>
            <td class="col-actions">
              <div class="row-actions">
                <button class="btn btn-secondary btn-sm js-blk-edit" data-id="${esc(b.id)}">编辑</button>
                <button class="btn btn-danger-ghost btn-sm js-blk-del" data-id="${esc(b.id)}">删除</button>
              </div>
            </td>
          </tr>`;
        }).join("");

        mlist.innerHTML = localBlkItems.map((b) => `<div class="log-mcard">
          <div class="log-mcard-top">
            <div class="log-mcard-domain">${esc(b.pattern)}</div>
            <span class="badge ${b.enabled ? "badge-deny" : "badge-gray"}">${b.enabled ? "拦截中" : "已禁用"}</span>
          </div>
          <div class="log-mcard-meta">
            <span class="badge ${b.match_type === "wildcard" ? "badge-blue" : "badge-gray"}">${b.match_type === "wildcard" ? "通配符" : "精确"}</span>
            <span>命中 ${b.hit_count || 0} 次</span>
            <span>${esc(b.note || "")}</span>
          </div>
          <div class="log-mcard-foot">
            <button class="btn btn-secondary btn-xs js-blk-edit" data-id="${esc(b.id)}">编辑</button>
            <button class="btn btn-danger-ghost btn-xs js-blk-del" data-id="${esc(b.id)}">删除</button>
          </div>
        </div>`).join("");
      }

      const bindLocal = (root) => {
        root.querySelectorAll(".js-blk-toggle").forEach((el) => {
          el.addEventListener("change", async () => {
            const item = localBlkItems.find((x) => x.id === el.dataset.id);
            if (!item) return;
            try {
              const res = await api("/api/v1/blacklist/" + encodeURIComponent(item.id), {
                method: "PUT",
                body: { pattern: item.pattern, match_type: item.match_type, note: item.note, enabled: el.checked },
              });
              showToast(res.message || "已更新黑名单状态", "success");
              loadBlacklistLocal();
            } catch (err) {
              el.checked = !el.checked;
              showToast(err.message, "error");
            }
          });
        });
        root.querySelectorAll(".js-blk-edit").forEach((el) => {
          el.addEventListener("click", () => {
            const item = localBlkItems.find((x) => x.id === el.dataset.id);
            if (item) openBlacklistModal(item);
          });
        });
        root.querySelectorAll(".js-blk-del").forEach((el) => {
          el.addEventListener("click", () => {
            const item = localBlkItems.find((x) => x.id === el.dataset.id);
            if (!item) return;
            openModal("确认删除黑名单规则", `<p>确定要删除 <strong class="mono">${esc(item.pattern)}</strong> 吗？若此前覆盖了已有白名单，解除后原白名单可能重新生效。</p>`, [
              { text: "取消", onClick: (close) => close() },
              {
                text: "确认删除",
                className: "btn-danger",
                onClick: async (close) => {
                  try {
                    const res = await api("/api/v1/blacklist/" + encodeURIComponent(item.id), { method: "DELETE" });
                    close();
                    showToast(res.message || "已删除", "success");
                    loadBlacklistLocal();
                  } catch (err) {
                    showToast(err.message, "error");
                  }
                },
              },
            ]);
          });
        });
      };
      bindLocal(tbody);
      bindLocal(mlist);

      // 渲染黑名单聚合拦截统计
      const agg = data.aggregated_hits || [];
      const aggBody = $("blk-agg-tbody");
      if (!agg.length) {
        aggBody.innerHTML = `<tr><td colspan="5" class="empty-cell">暂无黑名单拦截记录</td></tr>`;
      } else {
        aggBody.innerHTML = agg.map((h) => {
          const srcs = (h.sources || []).map((s) => `<span class="badge badge-deny">${esc(s.pattern)} · ${esc(s.source_name || s.source_id)}</span>`).join(" ");
          return `<tr>
            <td class="mono"><strong>${esc(h.domain)}</strong></td>
            <td><strong>${h.hit_count}</strong></td>
            <td>${srcs || "—"}</td>
            <td class="mono">${esc(h.last_client_ip || "—")}</td>
            <td class="mono">${esc(formatDateTime(h.last_seen))}</td>
          </tr>`;
        }).join("");
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function openBlacklistModal(existing = null) {
    const isEdit = Boolean(existing);
    const body = `
      <div class="field">
        <label for="m-blk-pattern">域名规则</label>
        <input id="m-blk-pattern" class="input mono" type="text" placeholder="例如 telemetry.example.com 或 *.ads.example.net" value="${esc(existing ? existing.pattern : "")}">
      </div>
      <div class="field">
        <label for="m-blk-type">匹配方式</label>
        <select id="m-blk-type" class="select">
          <option value="exact" ${!existing || existing.match_type === "exact" ? "selected" : ""}>精确匹配</option>
          <option value="wildcard" ${existing && existing.match_type === "wildcard" ? "selected" : ""}>通配符匹配（*.example.com）</option>
        </select>
      </div>
      <div class="field">
        <label for="m-blk-note">备注</label>
        <input id="m-blk-note" class="input" type="text" placeholder="可选用途说明" value="${esc(existing ? existing.note : "")}">
      </div>
      <label class="switch-label">
        <input id="m-blk-enabled" type="checkbox" ${!existing || existing.enabled ? "checked" : ""}>
        <span class="switch-ui"></span>
        <span>启用该黑名单规则</span>
      </label>
    `;
    openModal(isEdit ? "编辑黑名单规则" : "新增本地黑名单", body, [
      { text: "取消", onClick: (close) => close() },
      {
        text: isEdit ? "保存修改" : "添加并生效",
        className: "btn-primary",
        onClick: async (close) => {
          const payload = {
            pattern: $("m-blk-pattern").value.trim(),
            match_type: $("m-blk-type").value,
            note: $("m-blk-note").value.trim(),
            enabled: $("m-blk-enabled").checked,
          };
          try {
            const res = isEdit
              ? await api("/api/v1/blacklist/" + encodeURIComponent(existing.id), { method: "PUT", body: payload })
              : await api("/api/v1/blacklist", { method: "POST", body: payload });
            close();
            showToast(res.message || "黑名单已保存", "success");
            loadBlacklistLocal();
          } catch (err) {
            showToast(err.message, "error");
          }
        },
      },
    ]);
    $("m-blk-pattern").addEventListener("input", (e) => {
      if (e.target.value.trim().startsWith("*.")) $("m-blk-type").value = "wildcard";
    });
  }

  $("btn-blk-add")?.addEventListener("click", () => openBlacklistModal());
  $("btn-blk-import")?.addEventListener("click", () => {
    openModal("批量添加 / 导入黑名单", `
      <div class="field">
        <label for="m-blk-imp-note">统一备注（可选）</label>
        <input id="m-blk-imp-note" class="input" type="text" placeholder="例如 批量添加遥测域名">
      </div>
      <div class="field">
        <label for="m-blk-imp-text">每行一条域名或 *.example.com（支持 # 注释）</label>
        <textarea id="m-blk-imp-text" class="textarea mono" rows="7" placeholder="# 示例&#10;telemetry.example.com&#10;*.ads.example.net"></textarea>
      </div>
    `, [
      { text: "取消", onClick: (close) => close() },
      {
        text: "导入并生效",
        className: "btn-primary",
        onClick: async (close) => {
          try {
            const res = await api("/api/v1/blacklist/import", {
              method: "POST",
              body: { text: $("m-blk-imp-text").value, note: $("m-blk-imp-note").value.trim() },
            });
            close();
            showToast(`已导入：新增 ${res.added} 条，跳过重复 ${res.skipped} 条，无效 ${res.invalid_count} 条`, "success");
            loadBlacklistLocal();
          } catch (err) {
            showToast(err.message, "error");
          }
        },
      },
    ]);
  });
  $("btn-blk-batch-del")?.addEventListener("click", async () => {
    const ids = Array.from(document.querySelectorAll(".js-blk-chk:checked")).map((c) => c.dataset.id);
    if (!ids.length) {
      showToast("请先勾选要删除的黑名单规则", "error");
      return;
    }
    try {
      const res = await api("/api/v1/blacklist/batch-delete", { method: "POST", body: { ids } });
      showToast(res.message || "已批量删除", "success");
      loadBlacklistLocal();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  $("btn-blk-export-txt")?.addEventListener("click", () => {
    window.location.href = "/api/v1/blacklist/export?format=txt";
  });
  $("blk-check-all")?.addEventListener("change", (e) => {
    document.querySelectorAll(".js-blk-chk").forEach((c) => { c.checked = e.target.checked; });
  });
  $("blk-search")?.addEventListener("input", loadBlacklistLocal);
  $("blk-enabled-filter")?.addEventListener("change", loadBlacklistLocal);

  // ==================== 远程黑名单订阅 ====================
  const intervalLabel = { manual: "手动更新", "6h": "每 6 小时", "12h": "每 12 小时", "24h": "每 24 小时", "7d": "每 7 天" };
  const statusLabel = {
    active: ["已生效", "badge-allow"],
    pending_first: ["待首次拉取", "badge-gray"],
    pending_confirm: ["缩减待确认", "badge-orange"],
    error: ["更新失败", "badge-deny"],
    corrupt: ["缓存损坏", "badge-deny"],
    disabled: ["已禁用", "badge-gray"],
  };

  async function loadSubscriptions() {
    try {
      const data = await api("/api/v1/subscriptions");
      subItems = data.items || [];
      const root = $("subs-list");
      if (!subItems.length) {
        root.innerHTML = `<div class="card settings-card" style="grid-column:1/-1;text-align:center;color:var(--text-secondary)">暂无远程黑名单订阅，点击右上角「添加远程订阅」开始配置。</div>`;
        return;
      }
      root.innerHTML = subItems.map((s) => {
        const [stText, stCls] = statusLabel[s.status] || [s.status, "badge-gray"];
        const alerts = [];
        if (s.pending_shrink) {
          alerts.push(`<div class="sub-alert warn">${esc(s.pending_shrink_msg || "检测到规则数量异常锐减，已保留旧规则等待确认")}</div>`);
        }
        if (s.last_error) {
          alerts.push(`<div class="sub-alert err">${s.active ? "保留旧规则：" : "未生效："}${esc(s.last_error)}</div>`);
        }
        return `<div class="sub-card">
          <div class="sub-card-head">
            <div>
              <div class="sub-card-title">${esc(s.name)}</div>
              <div class="sub-card-url">${esc(s.url)}</div>
            </div>
            <span class="badge ${stCls}">${esc(stText)}</span>
          </div>
          ${s.description ? `<div class="field-hint">${esc(s.description)}</div>` : ""}
          <div class="sub-meta-grid">
            <div>有效规则：<strong>${s.rule_count || 0}</strong> 条</div>
            <div>更新周期：${esc(intervalLabel[s.update_interval || "24h"] || s.update_interval)}</div>
            <div>拉取方式：${s.use_socks5 ? "经 SOCKS5 代理" : "直连"}</div>
            <div>无效行：${s.invalid_count || 0} 条</div>
            <div>最近更新：${hasValidTime(s.last_success_at) ? esc(formatDateTime(s.last_success_at)) : "尚未成功"}</div>
            <div>下次更新：${hasValidTime(s.next_update_at) ? esc(formatDateTime(s.next_update_at)) : "手动"}</div>
          </div>
          ${alerts.join("")}
          <div class="sub-actions">
            <button class="btn btn-primary btn-xs js-sub-refresh" data-id="${esc(s.id)}">手动更新</button>
            ${s.pending_shrink ? `<button class="btn btn-secondary btn-xs js-sub-confirm" data-id="${esc(s.id)}">确认应用新规则</button>
            <button class="btn btn-ghost btn-xs js-sub-reject" data-id="${esc(s.id)}">保留旧规则</button>` : ""}
            <button class="btn btn-secondary btn-xs js-sub-edit" data-id="${esc(s.id)}">编辑</button>
            <button class="btn btn-danger-ghost btn-xs js-sub-del" data-id="${esc(s.id)}">删除</button>
          </div>
        </div>`;
      }).join("");

      root.querySelectorAll(".js-sub-refresh").forEach((b) => b.addEventListener("click", async () => {
        try {
          b.disabled = true;
          const res = await api(`/api/v1/subscriptions/${encodeURIComponent(b.dataset.id)}/refresh`, { method: "POST", body: { confirm_shrink: false } });
          showToast(res.message || "订阅已刷新", "success");
          loadSubscriptions();
        } catch (err) {
          showToast(err.message, "error");
          loadSubscriptions();
        }
      }));
      root.querySelectorAll(".js-sub-confirm").forEach((b) => b.addEventListener("click", async () => {
        try {
          const res = await api(`/api/v1/subscriptions/${encodeURIComponent(b.dataset.id)}/refresh`, { method: "POST", body: { confirm_shrink: true } });
          showToast(res.message || "已应用新订阅规则", "success");
          loadSubscriptions();
        } catch (err) { showToast(err.message, "error"); }
      }));
      root.querySelectorAll(".js-sub-reject").forEach((b) => b.addEventListener("click", async () => {
        try {
          const res = await api(`/api/v1/subscriptions/${encodeURIComponent(b.dataset.id)}/reject-shrink`, { method: "POST" });
          showToast(res.message || "已保留旧规则", "success");
          loadSubscriptions();
        } catch (err) { showToast(err.message, "error"); }
      }));
      root.querySelectorAll(".js-sub-edit").forEach((b) => b.addEventListener("click", () => {
        const item = subItems.find((x) => x.id === b.dataset.id);
        if (item) openSubModal(item);
      }));
      root.querySelectorAll(".js-sub-del").forEach((b) => b.addEventListener("click", () => {
        const item = subItems.find((x) => x.id === b.dataset.id);
        if (!item) return;
        openModal("确认删除订阅源", `<p>确定要删除订阅 <strong>${esc(item.name)}</strong> 及其本地缓存吗？其他订阅源不受影响。</p>`, [
          { text: "取消", onClick: (close) => close() },
          {
            text: "确认删除",
            className: "btn-danger",
            onClick: async (close) => {
              try {
                const res = await api(`/api/v1/subscriptions/${encodeURIComponent(item.id)}`, { method: "DELETE" });
                close();
                showToast(res.message || "已删除订阅", "success");
                loadSubscriptions();
              } catch (err) { showToast(err.message, "error"); }
            },
          },
        ]);
      }));
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function openSubModal(existing = null) {
    const isEdit = Boolean(existing);
    const iv = existing ? (existing.update_interval || "24h") : "24h";
    openModal(isEdit ? "编辑远程订阅" : "添加远程黑名单订阅", `
      <div class="field">
        <label for="m-sub-name">订阅名称</label>
        <input id="m-sub-name" class="input" type="text" placeholder="例如 PlayStation 遥测黑名单" value="${esc(existing ? existing.name : "")}">
      </div>
      <div class="field">
        <label for="m-sub-url">订阅 URL（仅支持 https://）</label>
        <input id="m-sub-url" class="input mono" type="text" placeholder="https://raw.githubusercontent.com/.../blacklist.txt" value="${esc(existing ? existing.url : "")}">
      </div>
      <div class="field">
        <label for="m-sub-desc">规则描述（可选）</label>
        <input id="m-sub-desc" class="input" type="text" value="${esc(existing ? existing.description : "")}">
      </div>
      <div class="field">
        <label for="m-sub-interval">自动更新周期</label>
        <select id="m-sub-interval" class="select">
          <option value="manual" ${iv === "manual" ? "selected" : ""}>手动更新</option>
          <option value="6h" ${iv === "6h" ? "selected" : ""}>每 6 小时</option>
          <option value="12h" ${iv === "12h" ? "selected" : ""}>每 12 小时</option>
          <option value="24h" ${iv === "24h" ? "selected" : ""}>每 24 小时（默认）</option>
          <option value="7d" ${iv === "7d" ? "selected" : ""}>每 7 天</option>
        </select>
      </div>
      <label class="switch-label">
        <input id="m-sub-socks5" type="checkbox" ${existing && existing.use_socks5 ? "checked" : ""}>
        <span class="switch-ui"></span>
        <span>经现有 SOCKS5 上游代理拉取</span>
      </label>
      <label class="switch-label">
        <input id="m-sub-enabled" type="checkbox" ${!existing || existing.enabled ? "checked" : ""}>
        <span class="switch-ui"></span>
        <span>启用该订阅源</span>
      </label>
    `, [
      { text: "取消", onClick: (close) => close() },
      {
        text: isEdit ? "保存" : "添加并立即拉取",
        className: "btn-primary",
        onClick: async (close) => {
          const payload = {
            name: $("m-sub-name").value.trim(),
            url: $("m-sub-url").value.trim(),
            description: $("m-sub-desc").value.trim(),
            update_interval: $("m-sub-interval").value,
            use_socks5: $("m-sub-socks5").checked,
            enabled: $("m-sub-enabled").checked,
          };
          try {
            const res = isEdit
              ? await api(`/api/v1/subscriptions/${encodeURIComponent(existing.id)}`, { method: "PUT", body: payload })
              : await api("/api/v1/subscriptions", { method: "POST", body: payload });
            close();
            showToast(res.message || "订阅已保存", res.fetch_error ? "error" : "success");
            loadSubscriptions();
          } catch (err) { showToast(err.message, "error"); }
        },
      },
    ]);
  }

  $("btn-sub-add")?.addEventListener("click", () => openSubModal());
  $("btn-sub-refresh-all")?.addEventListener("click", async () => {
    for (const s of subItems) {
      if (!s.enabled) continue;
      try {
        await api(`/api/v1/subscriptions/${encodeURIComponent(s.id)}/refresh`, { method: "POST", body: { confirm_shrink: false } });
      } catch (err) {
        showToast(`${s.name}：${err.message}`, "error");
      }
    }
    loadSubscriptions();
  });

  // ==================== 本地网络检测（Nintendo Switch / Switch 2） ====================
  async function loadConnectivity() {
    try {
      const data = await api("/api/v1/connectivity");
      const st = data.status || {};
      const cmds = data.external_commands || {};
      $("conn-nintendo-enabled").checked = Boolean(st.enabled);
      const badge = $("conn-state-badge");
      if (!st.enabled) {
        badge.className = "badge badge-gray";
        badge.textContent = "已关闭";
      } else if (st.state === "active") {
        badge.className = "badge badge-blue";
        badge.textContent = "已启用 · 已有命中";
      } else {
        badge.className = "badge badge-blue";
        badge.textContent = "已启用 · 等待设备请求";
      }
      $("conn-target-ip").textContent = st.target_ipv4 || "未配置 gateway_ipv4";
      $("conn-dns-count").textContent = String(st.dns_responses || 0);
      $("conn-http-count").textContent = String(st.http_responses || 0);
      $("conn-last-client").textContent = st.last_client_ip || "暂无";
      $("conn-last-time").textContent = st.last_hit_at ? formatDateTime(st.last_hit_at) : "暂无";
      $("conn-domains").innerHTML = (st.domains || []).map((d) => esc(d)).join("<br>");
      $("conn-ext-cmds").textContent = [
        "# Windows PowerShell:",
        cmds.powershell_dns || "",
        cmds.powershell_http || "",
        "",
        "# Linux / macOS:",
        cmds.linux_dns || "",
        cmds.linux_http || "",
      ].join("\n");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  $("conn-nintendo-enabled")?.addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    try {
      const res = await api("/api/v1/connectivity", { method: "PUT", body: { enabled } });
      showToast(res.message || "已更新设置", "success");
      loadConnectivity();
    } catch (err) {
      e.target.checked = !enabled;
      showToast(err.message, "error");
    }
  });

  $("btn-conn-refresh")?.addEventListener("click", loadConnectivity);
  $("btn-conn-selftest")?.addEventListener("click", async () => {
    const box = $("conn-selftest-result");
    try {
      const res = await api("/api/v1/connectivity/selftest", { method: "POST" });
      box.classList.remove("hidden");
      const head = res.ok
        ? `<div style="font-weight:600;color:var(--green);margin-bottom:6px">✓ 网关内部自检通过（${esc(res.domain)} → ${esc(res.target_ipv4)}，正文 ${esc(res.body_hex)}）</div>`
        : `<div style="font-weight:600;color:var(--red);margin-bottom:6px">✕ 网关内部自检未通过</div>`;
      const rows = (res.checks || []).map((c) => `<div class="selftest-row"><span>${c.passed ? "✓" : "✕"} ${esc(c.name)}</span><span class="mono text-muted">${esc(c.detail)}</span></div>`).join("");
      box.innerHTML = head + rows + `<p class="field-hint" style="margin-top:8px">${esc(res.note || "")}</p>`;
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  window.GWv1 = { loadPending, loadBlacklistTab, loadConnectivity };
})();
