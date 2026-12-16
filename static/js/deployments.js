(function () {
  "use strict";

  const panels = Array.from(document.querySelectorAll("[data-deployment-progress]"));
  if (!panels.length) return;

  const scheme = window.location.protocol === "https:" ? "wss" : "ws";

  panels.forEach((panel) => {
    const deploymentId = panel.dataset.deploymentId;
    if (!deploymentId) return;

    const label = panel.querySelector("[data-deployment-progress-label]");
    const message = panel.querySelector("[data-deployment-progress-message]");
    const error = panel.querySelector("[data-deployment-progress-error]");
    let socket = null;
    let terminal = false;

    const showError = () => {
      if (error) error.classList.remove("hidden");
    };

    try {
      socket = new WebSocket(`${scheme}://${window.location.host}/ws/deployments/${deploymentId}/`);
    } catch (err) {
      showError();
      return;
    }

    socket.addEventListener("message", (event) => {
      let payload;
      try {
        payload = JSON.parse(event.data);
      } catch (err) {
        return;
      }
      if (label && payload.status_label) label.textContent = payload.status_label;
      if (message && payload.message) message.textContent = payload.message;
      if (payload.terminal) {
        terminal = true;
        window.setTimeout(() => window.location.reload(), 750);
      }
    });

    socket.addEventListener("close", () => {
      if (!terminal) showError();
    });

    socket.addEventListener("error", () => {
      showError();
    });
  });
})();
