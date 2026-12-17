(function () {
  "use strict";

  const isTyping = (element) => {
    if (!element) return false;
    const tag = element.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || element.isContentEditable;
  };

  const source = document.getElementById("query-source");
  const editorHost = document.getElementById("query-editor");
  const publishDialog = document.getElementById("publish-dialog");
  let editor = null;

  const syncSource = () => {
    if (editor && source) source.value = editor.getValue();
  };

  const syncPublishBody = () => {
    const target = document.getElementById("publish-body");
    if (target && source) target.value = source.value;
  };

  const runValidation = () => {
    syncSource();
    const button = document.querySelector("[data-validate]");
    if (button) button.click();
  };

  const openPublish = () => {
    if (!publishDialog) return;
    syncSource();
    syncPublishBody();
    if (!publishDialog.open) publishDialog.showModal();
  };

  document.querySelectorAll("[data-publish-open]").forEach((button) => {
    button.addEventListener("click", openPublish);
  });

  document.querySelectorAll("[data-validate], [data-diff]").forEach((button) => {
    button.addEventListener("click", syncSource);
  });

  const publishForm = document.getElementById("publish-form");
  if (publishForm) {
    publishForm.addEventListener("submit", () => {
      syncSource();
      syncPublishBody();
    });
  }

  if (publishDialog && publishDialog.dataset.autoOpen === "true") {
    openPublish();
  }

  const metadataDialog = document.getElementById("metadata-dialog");
  document.querySelectorAll("[data-metadata-open]").forEach((button) => {
    button.addEventListener("click", () => {
      if (metadataDialog && !metadataDialog.open) metadataDialog.showModal();
    });
  });

  if (metadataDialog && metadataDialog.dataset.autoOpen === "true") {
    metadataDialog.showModal();
  }

  const archiveDialog = document.getElementById("archive-dialog");
  document.querySelectorAll("[data-archive-open]").forEach((button) => {
    button.addEventListener("click", () => {
      if (archiveDialog && !archiveDialog.open) archiveDialog.showModal();
    });
  });

  if (source && editorHost && window.require) {
    window.require.config({
      paths: {
        vs: "https://cdn.jsdelivr.net/npm/monaco-editor@0.52.2/min/vs",
      },
    });
    window.require(["vs/editor/editor.main"], function () {
      const monaco = window.monaco;
      monaco.editor.defineTheme("panoptes-dark", {
        base: "vs-dark",
        inherit: true,
        rules: [
          { token: "", foreground: "e2e8f0" },
          { token: "keyword", foreground: "c4b5fd" },
          { token: "string", foreground: "86efac" },
          { token: "number", foreground: "fcd34d" },
          { token: "comment", foreground: "64748b", fontStyle: "italic" },
          { token: "operator", foreground: "f9a8d4" },
        ],
        colors: {
          "editor.background": "#0f172a",
          "editor.foreground": "#e2e8f0",
          "editorLineNumber.foreground": "#475569",
          "editorLineNumber.activeForeground": "#94a3b8",
          "editor.selectionBackground": "#4338ca66",
          "editor.inactiveSelectionBackground": "#33415566",
          "editorCursor.foreground": "#818cf8",
          "editor.lineHighlightBackground": "#1e293b",
          "editorIndentGuide.background1": "#1e293b",
          "editorWidget.background": "#0f172a",
          "editorWidget.border": "#334155",
        },
      });

      editor = monaco.editor.create(editorHost, {
        value: source.value,
        language: editorHost.dataset.language || "plaintext",
        theme: "panoptes-dark",
        readOnly: editorHost.dataset.readonly === "true",
        automaticLayout: true,
        minimap: { enabled: false },
        scrollBeyondLastLine: false,
        wordWrap: "on",
        renderLineHighlight: "all",
        fontSize: 13,
        lineNumbersMinChars: 3,
        tabSize: 2,
        insertSpaces: true,
        padding: { top: 12, bottom: 12 },
        fontFamily: "'JetBrains Mono', 'Fira Code', ui-monospace, monospace",
      });

      source.classList.add("hidden");
      editorHost.classList.remove("hidden");
      editor.onDidChangeModelContent(syncSource);
      editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter, runValidation);
      if (publishDialog) {
        editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS, openPublish);
      }
      editor.addCommand(monaco.KeyCode.Escape, () => {
        if (document.activeElement) document.activeElement.blur();
      });
    });
  }

  let selectedIndex = -1;

  const rows = () => Array.from(document.querySelectorAll("[data-rule-row]"));

  const selectRow = (index) => {
    const items = rows();
    selectedIndex = index;
    items.forEach((row, rowIndex) => {
      const selected = rowIndex === index;
      row.setAttribute("aria-selected", selected ? "true" : "false");
      row.classList.toggle("bg-slate-800/70", selected);
      row.classList.toggle("ring-1", selected);
      row.classList.toggle("ring-inset", selected);
      row.classList.toggle("ring-indigo-500", selected);
    });
    if (items[index]) items[index].scrollIntoView({ block: "nearest" });
  };

  const refreshCatalog = () => {
    selectedIndex = -1;
    const items = rows();
    if (items.length && selectedIndex === -1) {
      items.forEach((row) => row.setAttribute("aria-selected", "false"));
    }
  };

  const searchInput = document.getElementById("id_q");
  const filterForm = document.getElementById("rule-filter-form");
  const tagInput = document.getElementById("id_tag");
  const tagOptions = document.getElementById("tag-options");
  const tagSearchUrl = filterForm ? filterForm.dataset.tagSearchUrl : "";
  let tagRequest = null;
  let tagTimer = null;

  const loadTagOptions = (query) => {
    if (!tagOptions || !tagSearchUrl) return;
    if (tagRequest) tagRequest.abort();
    const controller = new AbortController();
    tagRequest = controller;
    const url = `${tagSearchUrl}?q=${encodeURIComponent(query || "")}`;
    fetch(url, {
      headers: { "X-Requested-With": "XMLHttpRequest" },
      signal: controller.signal,
    })
      .then((response) => (response.ok ? response.json() : { results: [] }))
      .then((data) => {
        if (controller.signal.aborted) return;
        const options = (data.results || []).map((name) => {
          const option = document.createElement("option");
          option.value = name;
          return option;
        });
        tagOptions.replaceChildren(...options);
      })
      .catch(() => {});
  };

  if (tagInput && tagOptions && tagSearchUrl) {
    const scheduleTagLoad = () => {
      clearTimeout(tagTimer);
      tagTimer = setTimeout(() => loadTagOptions(tagInput.value), 150);
    };
    tagInput.addEventListener("focus", () => loadTagOptions(tagInput.value));
    tagInput.addEventListener("input", scheduleTagLoad);
  }

  const clearFilters = () => {
    if (!filterForm) return;
    filterForm.reset();
    if (typeof filterForm.requestSubmit === "function") {
      filterForm.requestSubmit();
    } else {
      filterForm.submit();
    }
  };

  document.addEventListener("keydown", (event) => {
    const target = document.activeElement;
    const meta = event.metaKey || event.ctrlKey;
    const hasDialog = Boolean(document.querySelector("dialog[open]"));

    if (meta && event.key === "Enter" && !hasDialog) {
      event.preventDefault();
      runValidation();
      return;
    }

    if (meta && event.key.toLowerCase() === "s" && !hasDialog && publishDialog) {
      event.preventDefault();
      openPublish();
      return;
    }

    if (hasDialog) return;

    if (!meta && !event.altKey && event.key === "e" && !isTyping(target)) {
      event.preventDefault();
      if (editor) {
        editor.focus();
      } else if (source) {
        source.focus();
      }
      return;
    }

    if (!meta && !event.altKey && event.key === "/" && !isTyping(target) && searchInput) {
      event.preventDefault();
      searchInput.focus();
      return;
    }

    if (event.key === "Escape" && target === searchInput) {
      event.preventDefault();
      searchInput.value = "";
      clearFilters();
      searchInput.blur();
      return;
    }

    if (!rows().length || isTyping(target) || meta || event.altKey) return;

    if (event.key === "j" || event.key === "k") {
      event.preventDefault();
      const items = rows();
      if (!items.length) return;
      if (event.key === "j") {
        selectRow(selectedIndex < 0 ? 0 : Math.min(selectedIndex + 1, items.length - 1));
      } else {
        selectRow(selectedIndex < 0 ? items.length - 1 : Math.max(selectedIndex - 1, 0));
      }
      return;
    }

    if (event.key === "Enter" && selectedIndex >= 0) {
      const selected = rows()[selectedIndex];
      if (selected && selected.dataset.href) {
        event.preventDefault();
        window.location.assign(selected.dataset.href);
      }
    }
  });

  refreshCatalog();

  document.body.addEventListener("htmx:afterSwap", (event) => {
    if (event.detail && event.detail.target && event.detail.target.id === "rule-results") {
      refreshCatalog();
    }
  });
})();
