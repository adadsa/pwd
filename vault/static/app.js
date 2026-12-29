/* 密码库前端：纯原生 JS，无第三方依赖。
 * 明文密码只在你点「显示/复制」时按需取一次（/api/items/<id>/secret），
 * 列表接口不返回密码。刷新页面后 token 从 sessionStorage 恢复，关标签即失效。 */
(function () {
  "use strict";

  var TOKEN_KEY = "vault_token";
  var state = {
    token: sessionStorage.getItem(TOKEN_KEY) || "",
    items: [],
    selectedId: "",
    idleSeconds: 900,
    formFieldCount: 0,
    lastActivity: Date.now(),
  };

  var $ = function (id) { return document.getElementById(id); };

  /* ---------- 通用 ---------- */

  function toast(text, kind) {
    var el = $("toast");
    el.textContent = text;
    el.className = "toast " + (kind || "");
    el.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { el.classList.add("hidden"); }, 2200);
  }

  function api(path, options) {
    options = options || {};
    var headers = options.headers || {};
    headers["Content-Type"] = "application/json";
    if (state.token) headers["X-Vault-Token"] = state.token;
    return fetch(path, {
      method: options.method || "GET",
      headers: headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (res.status === 401) {
          goLocked("会话已超时，请重新解锁");
          throw new Error(data.error || "未解锁");
        }
        if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
        return data;
      });
    });
  }

  function touch() { state.lastActivity = Date.now(); }

  /* ---------- 会话 ---------- */

  function goLocked(message) {
    state.token = "";
    sessionStorage.removeItem(TOKEN_KEY);
    $("app").classList.add("hidden");
    $("gate").classList.remove("hidden");
    $("master").value = "";
    $("master").focus();
    $("gate-msg").textContent = message || "";
  }

  function unlock(password) {
    $("gate-btn").disabled = true;
    api("/api/unlock", { method: "POST", body: { password: password } })
      .then(function (data) {
        state.token = data.token;
        sessionStorage.setItem(TOKEN_KEY, data.token);
        state.idleSeconds = data.idle_seconds || 900;
        touch();
        $("gate").classList.add("hidden");
        $("app").classList.remove("hidden");
        $("gate-msg").textContent = "";
        $("master").value = "";
        return loadItems();
      })
      .catch(function (err) { $("gate-msg").textContent = err.message; })
      .then(function () { $("gate-btn").disabled = false; });
  }

  function lock() {
    api("/api/lock", { method: "POST" }).catch(function () {}).then(function () {
      goLocked("已锁定");
      toast("已锁定", "ok");
    });
  }

  /* ---------- 列表 ---------- */

  function loadItems(query) {
    var url = "/api/items" + (query ? "?q=" + encodeURIComponent(query) : "");
    return api(url).then(function (data) {
      state.items = data.items || [];
      renderList();
    });
  }

  function renderList() {
    var ul = $("list");
    ul.innerHTML = "";
    $("list-empty").classList.toggle("hidden", state.items.length > 0);
    var lastCat = null;
    state.items.forEach(function (item) {
      var cat = item.category || "未分类";
      if (cat !== lastCat) {
        var head = document.createElement("li");
        head.className = "group-head";
        var count = state.items.filter(function (x) { return (x.category || "未分类") === cat; }).length;
        head.textContent = cat + "  ·  " + count;
        ul.appendChild(head);
        lastCat = cat;
      }
      var li = document.createElement("li");
      li.dataset.id = item.id;
      if (item.id === state.selectedId) li.className = "active";
      var name = document.createElement("span");
      name.className = "li-name";
      name.textContent = item.name || "(未命名)";
      var sub = document.createElement("span");
      sub.className = "li-sub";
      if (item.username) sub.textContent = item.username;
      else if (item.notes) sub.textContent = (item.notes.split("\n")[0] || "").slice(0, 28);
      li.appendChild(name);
      if (sub.textContent) li.appendChild(sub);
      li.addEventListener("click", function () { selectItem(item.id); });
      ul.appendChild(li);
    });
    $("total").textContent = state.items.length;
    var cats = {};
    state.items.forEach(function (i) { cats[i.category || "未分类"] = 1; });
    var dl = $("cat-list");
    dl.innerHTML = "";
    Object.keys(cats).sort().forEach(function (c) {
      var opt = document.createElement("option");
      opt.value = c;
      dl.appendChild(opt);
    });
  }

  var secretCache = {};

  function loadSecret(id) {
    if (secretCache[id]) return Promise.resolve(secretCache[id]);
    return api("/api/items/" + id + "/secret").then(function (data) {
      secretCache[id] = data;
      return data;
    });
  }

  function makeFieldRow(name, value) {
    var row = document.createElement("div");
    row.className = "field-row";
    var k = document.createElement("code");
    k.textContent = name;
    var v = document.createElement("span");
    v.className = "val mask";
    v.textContent = "••••••••";
    var shown = false;
    var btnShow = document.createElement("button");
    btnShow.className = "mini";
    btnShow.textContent = "显示";
    btnShow.addEventListener("click", function () {
      shown = !shown;
      v.textContent = shown ? (value || "(空)") : "••••••••";
      v.classList.toggle("mask", !shown);
      btnShow.textContent = shown ? "隐藏" : "显示";
    });
    var btnCopy = document.createElement("button");
    btnCopy.className = "mini";
    btnCopy.textContent = "复制";
    btnCopy.addEventListener("click", function () { copy(value, name); });
    row.appendChild(k);
    row.appendChild(v);
    row.appendChild(btnShow);
    row.appendChild(btnCopy);
    return row;
  }

  function humanSize(n) {
    if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
    if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
    return n + " B";
  }

  function uploadAttachment(itemId, file) {
    if (file.size > 20 * 1024 * 1024) { toast("附件不能超过 20MB", "err"); return; }
    var reader = new FileReader();
    reader.onload = function () {
      var parts = String(reader.result).split(",");
      var b64 = parts.length > 1 ? parts[1] : "";
      api("/api/items/" + itemId + "/attachments", { method: "POST", body: { name: file.name, data: b64 } })
        .then(function () {
          toast("附件已上传", "ok");
          var item = state.items.filter(function (i) { return i.id === itemId; })[0];
          if (item) renderAttachments(item);
        })
        .catch(function (e) { toast(e.message, "err"); });
    };
    reader.readAsDataURL(file);
  }

  function downloadAttachment(itemId, att) {
    fetch("/api/items/" + itemId + "/attachments/" + att.id, { headers: { "X-Vault-Token": state.token } })
      .then(function (res) { if (!res.ok) throw new Error("下载失败"); return res.blob(); })
      .then(function (blob) {
        var a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = att.name;
        a.click();
        URL.revokeObjectURL(a.href);
      })
      .catch(function (e) { toast(e.message, "err"); });
  }

  function renderAttachments(item) {
    var box = $("d-attach");
    box.innerHTML = "";
    var head = document.createElement("div");
    head.className = "attach-head";
    var up = document.createElement("button");
    up.className = "mini";
    up.textContent = "上传附件";
    var picker = document.createElement("input");
    picker.type = "file";
    picker.hidden = true;
    up.addEventListener("click", function () { picker.click(); });
    picker.addEventListener("change", function () {
      var f = picker.files && picker.files[0];
      if (f) uploadAttachment(item.id, f);
      picker.value = "";
    });
    head.appendChild(up);
    head.appendChild(picker);
    box.appendChild(head);

    api("/api/items/" + item.id + "/attachments").then(function (data) {
      var rows = data.attachments || [];
      if (!rows.length) {
        var hint = document.createElement("div");
        hint.className = "note-line";
        hint.textContent = "（暂无附件，可上传 .p12 证书 / .zip 打包 / 图片，单个 ≤ 20MB）";
        box.appendChild(hint);
        return;
      }
      rows.forEach(function (att) {
        var row = document.createElement("div");
        row.className = "field-row attach-row";
        var name = document.createElement("code");
        name.textContent = att.name;
        var meta = document.createElement("span");
        meta.className = "val";
        meta.textContent = humanSize(att.size) + " · " + att.created_at;
        var dl = document.createElement("button");
        dl.className = "mini";
        dl.textContent = "下载";
        dl.addEventListener("click", function () { downloadAttachment(item.id, att); });
        var del = document.createElement("button");
        del.className = "mini danger";
        del.textContent = "删除";
        del.addEventListener("click", function () {
          if (!confirm("删除附件「" + att.name + "」？")) return;
          api("/api/items/" + item.id + "/attachments/" + att.id, { method: "DELETE" })
            .then(function () { toast("附件已删除", "ok"); renderAttachments(item); })
            .catch(function (e) { toast(e.message, "err"); });
        });
        row.appendChild(name);
        row.appendChild(meta);
        row.appendChild(dl);
        row.appendChild(del);
        box.appendChild(row);
      });
    }).catch(function (e) { box.textContent = "附件加载失败：" + e.message; });
  }

  function renderFields(item) {
    var box = $("d-fields");
    box.innerHTML = "";
    var meta = item.fields || [];
    if (!meta.length) { box.textContent = "—"; return; }
    loadSecret(item.id).then(function (secret) {
      var values = {};
      (secret.fields || []).forEach(function (f) { values[f.name] = f.value; });
      box.innerHTML = "";
      meta.forEach(function (f) { box.appendChild(makeFieldRow(f.name, values[f.name] || "")); });
    }).catch(function () { box.textContent = "（读取失败）"; });
  }

  function selectItem(id) {
    state.selectedId = id;
    renderList();
    var item = state.items.filter(function (i) { return i.id === id; })[0];
    if (!item) return;
    $("form").classList.add("hidden");
    $("empty-hint").classList.add("hidden");
    $("detail").classList.remove("hidden");
    $("d-name").textContent = item.name || "";
    $("d-cat").textContent = item.category || "未分类";
    $("d-user").textContent = item.username || "—";
    $("d-url").textContent = item.url || "—";
    $("d-cat2").textContent = item.category || "未分类";
    $("d-source").textContent = item.source || "—";
    $("d-notes").textContent = item.notes || "—";
    $("d-updated").textContent = item.updated_at || "—";
    renderFields(item);
    renderAttachments(item);
    $("dd-pass").classList.toggle("hidden", !item.has_password);
    $("dt-pass").classList.toggle("hidden", !item.has_password);
    var pass = $("d-pass");
    pass.textContent = "••••••••";
    pass.dataset.value = "";
    pass.classList.add("mask");
    $("btn-reveal").textContent = "显示";
  }

  function reveal() {
    if (!state.selectedId) return;
    var pass = $("d-pass");
    if (pass.dataset.value) {
      pass.textContent = "••••••••";
      pass.classList.add("mask");
      pass.dataset.value = "";
      $("btn-reveal").textContent = "显示";
      return;
    }
    api("/api/items/" + state.selectedId + "/secret").then(function (data) {
      pass.dataset.value = data.password || "";
      pass.textContent = data.password || "(空)";
      pass.classList.remove("mask");
      $("btn-reveal").textContent = "隐藏";
    }).catch(function (err) { toast(err.message, "err"); });
  }

  function copy(text, label) {
    if (!text) { toast("没有内容可复制", "err"); return; }
    var done = function () { toast((label || "内容") + "已复制", "ok"); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text, done); });
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); done(); } catch (e) { toast("复制失败", "err"); }
    document.body.removeChild(ta);
  }

  /* ---------- 表单 ---------- */

  function addFieldRow(name, value) {
    var row = document.createElement("div");
    row.className = "field-edit-row";
    var nameInput = document.createElement("input");
    nameInput.className = "f-name";
    nameInput.placeholder = "字段名（如 DB_PASSWORD）";
    nameInput.value = name || "";
    var valueInput = document.createElement("input");
    valueInput.className = "f-value";
    valueInput.type = "password";
    valueInput.placeholder = "值";
    valueInput.value = value || "";
    var eye = document.createElement("button");
    eye.type = "button";
    eye.className = "mini";
    eye.textContent = "显示";
    eye.addEventListener("click", function () {
      var show = valueInput.type === "password";
      valueInput.type = show ? "text" : "password";
      eye.textContent = show ? "隐藏" : "显示";
    });
    var remove = document.createElement("button");
    remove.type = "button";
    remove.className = "mini danger";
    remove.textContent = "删除";
    remove.addEventListener("click", function () { row.remove(); });
    row.appendChild(nameInput);
    row.appendChild(valueInput);
    row.appendChild(eye);
    row.appendChild(remove);
    $("f-fields").appendChild(row);
  }

  function openForm(item) {
    $("detail").classList.add("hidden");
    $("empty-hint").classList.add("hidden");
    $("form").classList.remove("hidden");
    $("form-title").textContent = item && item.id ? "编辑条目" : "新增条目";
    $("f-fields").innerHTML = "";
    state.formFieldCount = (item && item.fields) ? item.fields.length : 0;
    if (item && item.id) {
      loadSecret(item.id).then(function (secret) {
        $("f-fields").innerHTML = "";
        (secret.fields || []).forEach(function (f) { addFieldRow(f.name, f.value); });
        /* 带出现有密码：否则「显示密码」勾上也是一个空框（2026-12-07 反馈） */
        if (!$("f-pass").value) {
          $("f-pass").value = secret.password || "";
        }
      }).catch(function (err) { toast("字段读取失败：" + err.message, "err"); });
    }
    $("f-id").value = item && item.id ? item.id : "";
    $("f-name").value = item ? (item.name || "") : "";
    $("f-cat").value = item ? (item.category || "") : "";
    $("f-user").value = item ? (item.username || "") : "";
    $("f-pass").value = "";
    $("f-pass").placeholder = item && item.id ? "（已带出当前密码，清空 = 不修改）" : "";
    $("f-url").value = item ? (item.url || "") : "";
    $("f-source").value = item ? (item.source || "") : "";
    $("f-notes").value = item ? (item.notes || "") : "";
    $("f-show").checked = false;
    $("f-pass").type = "password";
    $("f-name").focus();
  }

  function saveForm(event) {
    event.preventDefault();
    var id = $("f-id").value;
    var payload = {
      id: id || undefined,
      name: $("f-name").value,
      category: $("f-cat").value,
      username: $("f-user").value,
      url: $("f-url").value,
      source: $("f-source").value.trim(),
      notes: $("f-notes").value,
    };
    var pass = $("f-pass").value;
    if (pass || !id) payload.password = pass;
    var fields = [];
    Array.prototype.forEach.call(document.querySelectorAll("#f-fields .field-edit-row"), function (row) {
      var name = row.querySelector(".f-name").value.trim();
      var value = row.querySelector(".f-value").value;
      if (name) fields.push({ name: name, value: value });
    });
    if (id && state.formFieldCount > 0 && fields.length === 0 && !confirm("这个条目的自定义字段会被清空，确定保存？")) {
      return;
    }
    payload.fields = fields;
    delete secretCache[id];
    api("/api/items", { method: "POST", body: payload }).then(function (data) {
      toast("已保存", "ok");
      state.selectedId = data.id;
      return loadItems($("search").value).then(function () { selectItem(data.id); });
    }).catch(function (err) { toast(err.message, "err"); });
  }

  function uniqueCopyName(base) {
    var names = {};
    state.items.forEach(function (i) { names[i.name] = 1; });
    var candidate = base + "_copy";
    var n = 2;
    while (names[candidate]) { candidate = base + "_copy" + n; n += 1; }
    return candidate;
  }

  function duplicateItem() {
    if (!state.selectedId) return;
    var item = state.items.filter(function (i) { return i.id === state.selectedId; })[0];
    if (!item) return;
    loadSecret(item.id).then(function (secret) {
      return api("/api/items", {
        method: "POST",
        body: {
          name: uniqueCopyName(item.name || "条目"),
          category: item.category || "",
          username: item.username || "",
          password: secret.password || "",
          url: item.url || "",
          notes: item.notes || "",
          source: item.source || "",
          tags: item.tags || [],
          fields: secret.fields || [],
        },
      });
    }).then(function (data) {
      toast("已复制", "ok");
      state.selectedId = data.id;
      return loadItems($("search").value).then(function () { selectItem(data.id); });
    }).catch(function (err) { toast(err.message, "err"); });
  }

  function deleteItem() {
    if (!state.selectedId) return;
    var item = state.items.filter(function (i) { return i.id === state.selectedId; })[0];
    if (!confirm("确定删除「" + (item ? item.name : "") + "」？不可恢复。")) return;
    delete secretCache[state.selectedId];
    api("/api/items/" + state.selectedId, { method: "DELETE" }).then(function () {
      toast("已删除", "ok");
      state.selectedId = "";
      $("detail").classList.add("hidden");
      $("empty-hint").classList.remove("hidden");
      return loadItems($("search").value);
    }).catch(function (err) { toast(err.message, "err"); });
  }

  function changeMaster() {
    var next = prompt("新的主密码（至少 8 位，忘了不可恢复）：");
    if (!next) return;
    if (next.length < 8) { toast("至少 8 位", "err"); return; }
    var again = prompt("再输一次新主密码：");
    if (again !== next) { toast("两次不一致", "err"); return; }
    api("/api/passwd", { method: "POST", body: { new_password: next } }).then(function (data) {
      alert("已重加密 " + data.reencrypted + " 条，需要重新解锁。");
      goLocked("主密码已更换，请用新密码解锁");
    }).catch(function (err) { toast(err.message, "err"); });
  }

  function doExportExcel() {
    var pwd = prompt("请输入导出密码：");
    if (!pwd) return;
    fetch("/api/export/excel", {
      method: "POST",
      headers: { "X-Vault-Token": state.token, "Content-Type": "application/json" },
      body: JSON.stringify({ password: pwd }),
    }).then(function (res) {
      if (!res.ok) {
        return res.json().then(function (d) { throw new Error(d.error || "导出失败"); });
      }
      return res.blob();
    }).then(function (blob) {
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "vault-export-" + new Date().toISOString().slice(0, 19).replace(/[:T]/g, "") + ".xlsx";
      a.click();
      URL.revokeObjectURL(a.href);
      toast("Excel 已导出", "ok");
    }).catch(function (e) { toast(e.message, "err"); });
  }

  function exportExcel() {
    api("/api/export/status").then(function (st) {
      if (st.configured) return doExportExcel();
      var nw = prompt("还没有导出密码。设置一个（至少 6 位，且不能与登录密码相同）：");
      if (!nw) return;
      var again = prompt("再输一次导出密码：");
      if (again !== nw) { toast("两次不一致", "err"); return; }
      var master = prompt("请输入登录（主）密码以确认：");
      if (!master) return;
      return api("/api/export/password", {
        method: "POST",
        body: { new_password: nw, master_password: master },
      }).then(function () {
        toast("导出密码已设置", "ok");
        doExportExcel();
      });
    }).catch(function (e) { toast(e.message, "err"); });
  }

  function exportBackup() {
    if (!confirm("导出**加密**备份包？（明文导出请用 CLI：vault.cli export --plaintext）")) return;
    fetch("/api/export", { headers: { "X-Vault-Token": state.token } })
      .then(function (res) { return res.blob(); })
      .then(function (blob) {
        var a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "vault-export-" + new Date().toISOString().slice(0, 19).replace(/[:T]/g, "") + ".json";
        a.click();
        URL.revokeObjectURL(a.href);
        toast("备份已下载", "ok");
      })
      .catch(function (err) { toast(err.message, "err"); });
  }

  /* ---------- 空闲倒计时 ---------- */

  function tick() {
    if (!state.token) return;
    var left = state.idleSeconds - Math.floor((Date.now() - state.lastActivity) / 1000);
    $("idle").textContent = left > 0 ? ("空闲自动锁定：" + left + "s") : "正在锁定…";
    if (left <= 0) {
      api("/api/lock", { method: "POST" }).catch(function () {}).then(function () {
        goLocked("空闲超时，已锁定");
      });
    }
  }

  /* ---------- 事件绑定 ---------- */

  function bind() {
    $("gate-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var value = $("master").value;
      if (!value) return;
      unlock(value);
    });

    ["click", "keydown", "mousemove"].forEach(function (ev) {
      document.addEventListener(ev, touch, true);
    });
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) {
        var idle = Math.floor((Date.now() - state.lastActivity) / 1000);
        if (state.token && idle >= state.idleSeconds) {
          api("/api/lock", { method: "POST" }).catch(function () {}).then(function () {
            goLocked("空闲超时，已锁定");
          });
        }
      }
    });

    $("btn-lock").addEventListener("click", lock);
    $("btn-add").addEventListener("click", function () { openForm(null); });
    $("btn-add-field").addEventListener("click", function () { addFieldRow("", ""); });
    $("btn-edit").addEventListener("click", function () {
      var item = state.items.filter(function (i) { return i.id === state.selectedId; })[0];
      if (item) openForm(item);
    });
    $("btn-del").addEventListener("click", deleteItem);
    $("btn-dup").addEventListener("click", duplicateItem);
    $("btn-reveal").addEventListener("click", reveal);
    $("btn-export").addEventListener("click", exportBackup);
    $("btn-xlsx").addEventListener("click", exportExcel);
    $("btn-passwd").addEventListener("click", changeMaster);
    $("btn-cancel").addEventListener("click", function () {
      $("form").classList.add("hidden");
      if (state.selectedId) selectItem(state.selectedId);
      else $("empty-hint").classList.remove("hidden");
    });
    $("form").addEventListener("submit", saveForm);
    $("f-show").addEventListener("change", function () {
      var show = this.checked;
      $("f-pass").type = show ? "text" : "password";
      /* 自定义字段也一起切（2026-12-07 反馈：只切主密码框，字段仍打码） */
      Array.prototype.forEach.call(document.querySelectorAll("#f-fields .f-value"), function (input) {
        input.type = show ? "text" : "password";
      });
      Array.prototype.forEach.call(document.querySelectorAll("#f-fields .field-edit-row"), function (row) {
        var eye = row.querySelector("button.mini:not(.danger)");
        if (eye) eye.textContent = show ? "隐藏" : "显示";
      });
    });
    $("search").addEventListener("input", function () {
      loadItems(this.value).catch(function (err) { toast(err.message, "err"); });
    });
    document.querySelectorAll(".copy").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var field = btn.dataset.field;
        var item = state.items.filter(function (i) { return i.id === state.selectedId; })[0];
        if (!item) return;
        if (field === "password") {
          api("/api/items/" + item.id + "/secret").then(function (data) {
            copy(data.password, "密码");
          }).catch(function (err) { toast(err.message, "err"); });
          return;
        }
        copy(item[field], field === "username" ? "账号" : "地址");
      });
    });
    setInterval(tick, 1000);
  }

  /* ---------- 启动 ---------- */

  bind();
  api("/api/status").then(function (data) {
    $("db-path").textContent = "vault.db（" + data.total + " 条）";
    if (state.token) {
      loadItems().then(function () {
        $("gate").classList.add("hidden");
        $("app").classList.remove("hidden");
      }).catch(function () { goLocked(); });
    }
  }).catch(function () {});
})();
