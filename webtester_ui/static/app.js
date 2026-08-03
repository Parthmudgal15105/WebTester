(() => {
  "use strict";

  document.querySelectorAll("[data-select-scanners]").forEach((button) => {
    button.addEventListener("click", () => {
      const checked = button.dataset.selectScanners === "all";
      document.querySelectorAll('input[name="scanner"]').forEach((input) => {
        input.checked = checked;
      });
    });
  });

  document.querySelectorAll("[data-reveals]").forEach((control) => {
    const target = document.querySelector(`#${CSS.escape(control.dataset.reveals || "")}`);
    if (!target) return;
    const update = () => {
      target.hidden = !control.checked;
      target.querySelectorAll("input, textarea, select").forEach((input) => {
        input.disabled = !control.checked;
      });
    };
    control.addEventListener("change", update);
    update();
  });

  const advancedForm = document.querySelector("form.advanced-form[data-scan-form]");
  if (advancedForm) {
    const allowedHosts = advancedForm.querySelector('textarea[name="allowed_hosts"]');
    const suggestHosts = () => {
      if (!allowedHosts || allowedHosts.value.trim()) return;
      const hosts = [];
      ["target", "api_base_url"].forEach((name) => {
        const value = advancedForm.querySelector(`[name="${name}"]`)?.value.trim();
        if (!value) return;
        try {
          const host = new URL(value).hostname;
          if (host && !hosts.includes(host)) hosts.push(host);
        } catch {
          // Native and server validation provide the user-facing URL error.
        }
      });
      if (hosts.length) allowedHosts.value = hosts.join("\n");
    };
    advancedForm.querySelectorAll('input[name="target"], input[name="api_base_url"]').forEach((input) => {
      input.addEventListener("blur", suggestHosts);
    });
  }

  const reviewForm = document.querySelector("[data-review-form]");
  if (reviewForm) {
    const scope = reviewForm.querySelector("[data-scope-reviewed]");
    const typed = reviewForm.querySelector("[data-typed-confirmation]");
    const button = reviewForm.querySelector("[data-run-button]");
    const phrase = reviewForm.dataset.confirmation || "";
    const update = () => {
      button.disabled = !scope.checked || (typed && typed.value.trim() !== phrase);
    };
    scope.addEventListener("change", update);
    typed?.addEventListener("input", update);
    update();
  }

  const log = document.querySelector("#scan-events");
  if (!log || log.dataset.terminal === "true" || !window.EventSource) return;

  let lastEventId = 0;
  log.querySelectorAll("[data-event-id]").forEach((item) => {
    lastEventId = Math.max(lastEventId, Number(item.dataset.eventId || 0));
  });
  const separator = log.dataset.eventUrl.includes("?") ? "&" : "?";
  const source = new EventSource(`${log.dataset.eventUrl}${separator}after=${lastEventId}`);

  source.addEventListener("scan_event", (event) => {
    const item = JSON.parse(event.data);
    const row = document.createElement("div");
    row.className = `event event-${item.level}`;
    row.dataset.eventId = item.event_id;
    const time = document.createElement("time");
    time.textContent = item.created_at.slice(11, 19);
    const message = document.createElement("span");
    message.textContent = item.message;
    row.append(time, message);
    log.append(row);
    log.scrollTop = log.scrollHeight;
  });

  source.addEventListener("scan_finished", (event) => {
    const item = JSON.parse(event.data);
    const state = document.querySelector("#scan-state");
    if (state) state.textContent = item.state.replaceAll("_", " ");
    source.close();
    window.setTimeout(() => window.location.reload(), 400);
  });

  source.addEventListener("scan_runtime", (event) => {
    const item = JSON.parse(event.data);
    Object.entries(item).forEach(([key, value]) => {
      const output = document.querySelector(`[data-runtime-field="${CSS.escape(key)}"]`);
      if (output && key !== "outcomes") output.textContent = String(value).replaceAll("_", " ");
    });
    const list = document.querySelector("[data-scanner-outcomes]");
    if (!list || !Array.isArray(item.outcomes)) return;
    list.querySelector("[data-empty-outcomes]")?.remove();
    item.outcomes.forEach((outcome) => {
      let row = list.querySelector(`[data-scanner-id="${CSS.escape(outcome.scanner_id)}"]`);
      if (!row) {
        row = document.createElement("article");
        row.dataset.scannerId = outcome.scanner_id;
        row.append(document.createElement("span"), document.createElement("div"));
        row.lastElementChild.append(document.createElement("strong"), document.createElement("small"));
        list.append(row);
      }
      const status = row.firstElementChild;
      status.className = `status status-${outcome.status}`;
      status.textContent = outcome.status;
      row.querySelector("strong").textContent = outcome.scanner_name;
      row.querySelector("small").textContent = `${outcome.request_count} requests · ${outcome.finding_count} findings · ${Number(outcome.elapsed_seconds).toFixed(2)}s`;
    });
  });

  source.onerror = () => {
    source.close();
    window.setTimeout(() => window.location.reload(), 1500);
  };
})();
