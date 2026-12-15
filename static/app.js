(() => {
  const $ = (id) => document.getElementById(id);
  const drawer = $("detail-drawer"), backdrop = $("drawer-backdrop");
  const palette = $("command-palette"), paletteInput = $("palette-input");
  const toasts = $("toast-container");

  const openDrawer = (row) => {
    if (!drawer || !row) return;
    $("drawer-title").textContent = row.dataset.title || "Details";
    const url = row.dataset.drawerUrl;
    if (url && window.htmx) window.htmx.ajax("GET", url, { target: "#drawer-body", swap: "innerHTML" });
    else {
      const tpl = $(row.dataset.detail || "");
      $("drawer-body").innerHTML = "";
      if (tpl?.content) $("drawer-body").appendChild(tpl.content.cloneNode(true));
    }
    drawer.classList.add("open");
    backdrop?.classList.add("open");
  };

  const closeDrawer = () => { drawer?.classList.remove("open"); backdrop?.classList.remove("open"); };
  const togglePalette = () => {
    if (!palette) return;
    if (palette.open) return palette.close();
    palette.showModal();
    if (paletteInput) { paletteInput.value = ""; paletteInput.focus(); }
  };

  const copyToClipboard = async (text) => {
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fallback für HTTP/localhost
      }
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  };

  const showCopyFeedback = (btn) => {
    if (!btn.dataset.copyOriginalText) {
      btn.dataset.copyOriginalText = btn.textContent || "";
    }
    if (btn._copyTimer) clearTimeout(btn._copyTimer);
    btn.textContent = "Kopiert ✓";
    btn.classList.add("is-copied");
    btn._copyTimer = setTimeout(() => {
      btn.textContent = btn.dataset.copyOriginalText || "";
      btn.classList.remove("is-copied");
      delete btn._copyTimer;
    }, 1800);
  };

  const DEFAULT_DOC_LINK_FORMAT = "[{code}: {title}]({url})";

  const escapeMarkdownLinkText = (text) =>
    text.replace(/\[/g, "\\[").replace(/\]/g, "\\]");

  const formatDocMarkdownLink = (template, code, title, url) => {
    const escapedTitle = escapeMarkdownLinkText(title || "");
    const trimmedCode = (code || "").trim();
    if (!trimmedCode) {
      return `[${escapedTitle}](${url})`;
    }
    const escapedCode = escapeMarkdownLinkText(trimmedCode);
    const effectiveTemplate =
      template && template.trim() ? template : DEFAULT_DOC_LINK_FORMAT;
    return effectiveTemplate.replace(/\{(code|title|url)\}/g, (_, key) => {
      if (key === "code") return escapedCode;
      if (key === "title") return escapedTitle;
      return url;
    });
  };

  const resolveHeadingAnchorId = (heading) => {
    if (heading.id) return heading.id;
    const innerAnchor = heading.querySelector("a[id]");
    if (innerAnchor?.id) return innerAnchor.id;
    const prev = heading.previousElementSibling;
    if (!prev) return "";
    if (prev.matches?.("a[id]") && prev.id) return prev.id;
    if (
      prev.tagName === "P" &&
      prev.children.length === 1 &&
      prev.firstElementChild?.matches?.("a[id]") &&
      prev.textContent.trim() === ""
    ) {
      return prev.firstElementChild.id || "";
    }
    return "";
  };

  const enhanceMarkdownHeadingAnchors = (root = document) => {
    const articles = root.querySelectorAll?.(".markdown-body[data-doc-url]") || [];
    const docLinkFormat =
      document.body?.getAttribute("data-doc-link-format") || DEFAULT_DOC_LINK_FORMAT;
    for (const article of articles) {
      const docUrl = article.getAttribute("data-doc-url") || "";
      const docCode = (article.getAttribute("data-doc-code") || "").trim();
      if (!docUrl) continue;

      const headings = article.querySelectorAll("h1, h2, h3, h4");
      for (const heading of headings) {
        if (heading.querySelector(".heading-anchor-copy")) continue;
        const anchorId = resolveHeadingAnchorId(heading);
        if (!anchorId) continue;

        const titleText = (heading.textContent || "").replace(/\s+/g, " ").trim();
        if (!titleText) continue;

        const mdLink = formatDocMarkdownLink(
          docLinkFormat,
          docCode,
          titleText,
          `${docUrl}#${anchorId}`
        );

        heading.classList.add("has-anchor-copy");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "heading-anchor-copy";
        btn.textContent = "#";
        btn.setAttribute("data-copy-markdown", mdLink);
        btn.setAttribute("aria-label", `Markdown-Link zu „${titleText}“ kopieren`);
        btn.setAttribute("title", "Markdown-Link zu diesem Abschnitt kopieren");
        heading.appendChild(btn);
      }
    }
  };

  document.addEventListener("click", (e) => {
    const copyBtn = e.target.closest?.("[data-copy-markdown]");
    if (copyBtn) {
      e.preventDefault();
      const md = copyBtn.getAttribute("data-copy-markdown") || "";
      if (!md) return;
      copyToClipboard(md).then((ok) => {
        if (ok) showCopyFeedback(copyBtn);
      });
      return;
    }

    const row = e.target.closest?.("tr.selectable-row");
    if (!row || e.target.closest("a, button, input, select, form")) return;
    openDrawer(row);
  });

  $("drawer-close")?.addEventListener("click", closeDrawer);
  backdrop?.addEventListener("click", closeDrawer);
  $("palette-open")?.addEventListener("click", togglePalette);

  document.body.addEventListener("htmx:afterSwap", (e) => {
    if (e.detail?.target?.id === "drawer-body") { drawer?.classList.add("open"); backdrop?.classList.add("open"); }
    enhanceMarkdownHeadingAnchors(e.detail?.target || document);
  });

  document.body.addEventListener("showToast", (e) => {
    if (!toasts || !e.detail?.message) return;
    const el = document.createElement("div");
    el.className = `toast toast-${e.detail.level || "info"}`;
    el.setAttribute("role", "status");
    el.textContent = e.detail.message;
    toasts.appendChild(el);
    setTimeout(() => el.remove(), 4000);
  });

  const themeBtn = $("theme-toggle");
  const isDark = () => (document.documentElement.dataset.theme ? document.documentElement.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches);
  const applyTheme = (t) => {
    if (t) document.documentElement.dataset.theme = t;
    if (themeBtn) themeBtn.textContent = isDark() ? "Hell" : "Dunkel";
  };
  applyTheme(localStorage.getItem("ins-isms-theme") || "");
  themeBtn?.addEventListener("click", () => {
    const next = isDark() ? "light" : "dark";
    localStorage.setItem("ins-isms-theme", next);
    applyTheme(next);
  });
  const readBodyCsrfToken = () => {
    const raw = document.body?.getAttribute("hx-headers");
    if (!raw) return "";
    try {
      const parsed = JSON.parse(raw);
      return typeof parsed?.["X-CSRF-Token"] === "string" ? parsed["X-CSRF-Token"] : "";
    } catch {
      return "";
    }
  };

  // Native POST-Formulare (inkl. multipart/form-data) erhalten vor dem Absenden das Session-CSRF-Token,
  // sofern nicht bereits ein serverseitig gerendertes Token-Feld vorhanden ist.
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    if ((form.method || "").toLowerCase() !== "post") return;

    const token = readBodyCsrfToken();
    if (!token) return;

    const existing = form.querySelector('input[name="csrf_token"], input[name="_csrf"]');
    if (existing) {
      if (!existing.value) existing.value = token;
      return;
    }

    const input = document.createElement("input");
    input.type = "hidden";
    input.name = "csrf_token";
    input.value = token;
    form.prepend(input);
  });

  enhanceMarkdownHeadingAnchors(document);
})();
