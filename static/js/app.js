(function () {
  "use strict";

  const isTyping = (element) => {
    if (!element) return false;
    const tag = element.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || element.isContentEditable;
  };

  const openDialog = (id) => {
    const dialog = document.getElementById(id);
    if (dialog && typeof dialog.showModal === "function") {
      dialog.showModal();
    }
  };

  document.addEventListener("keydown", (event) => {
    if (event.key === "?" && !isTyping(document.activeElement) && !event.metaKey && !event.ctrlKey) {
      event.preventDefault();
      openDialog("shortcuts-dialog");
    }
  });

  document.querySelectorAll("[data-managed-override-open]").forEach((button) => {
    button.addEventListener("click", () => {
      openDialog(button.dataset.managedOverrideOpen);
    });
  });

  document.querySelectorAll("[data-dialog-close]").forEach((button) => {
    button.addEventListener("click", () => {
      const dialog = document.getElementById(button.dataset.dialogClose);
      if (dialog) dialog.close();
    });
  });

  document.querySelectorAll("dialog").forEach((dialog) => {
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  });

  const confirmDialog = document.getElementById("confirm-dialog");
  const confirmMessage = document.getElementById("confirm-dialog-message");
  let pendingForm = null;

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (form.dataset.confirmed === "true") return;
      event.preventDefault();
      pendingForm = form;
      if (confirmMessage) {
        confirmMessage.textContent = form.dataset.confirm || "Are you sure?";
      }
      if (confirmDialog) {
        confirmDialog.showModal();
      }
    });
  });

  if (confirmDialog) {
    confirmDialog.addEventListener("close", () => {
      if (confirmDialog.returnValue === "confirm" && pendingForm) {
        pendingForm.dataset.confirmed = "true";
        pendingForm.submit();
      }
      pendingForm = null;
    });
  }
})();
