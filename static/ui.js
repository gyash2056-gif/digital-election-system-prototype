"use strict";

// Sign out authenticated users when they explicitly reload a page.
const navigationEntry = performance.getEntriesByType("navigation")[0];
if (navigationEntry?.type === "reload") {
  const logoutForm = document.querySelector('form[action$="/logout"]');
  if (logoutForm) {
    document.documentElement.classList.add("session-ending");
    logoutForm.requestSubmit();
  }
}

// Render each configured Cloudflare Turnstile widget explicitly so it can be reset after use.
if (window.turnstile) {
  document.querySelectorAll("[data-turnstile-widget]").forEach((widget) => {
    if (!widget.dataset.widgetId) {
      widget.dataset.widgetId = window.turnstile.render(widget, { sitekey: widget.dataset.sitekey });
    }
  });
}

// Submit local credentials in the background so failed attempts update in place.
document.addEventListener("submit", async (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || !form.matches("[data-login-form]")) return;
  event.preventDefault();

  const main = document.querySelector("main#main");
  const submitButton = form.querySelector('button[type="submit"]');
  const originalLabel = submitButton?.textContent;
  if (submitButton) {
    submitButton.disabled = true;
    submitButton.textContent = "Checking…";
  }
  form.setAttribute("aria-busy", "true");

  try {
    const response = await fetch(form.action, {
      method: "POST",
      body: new FormData(form),
      credentials: "same-origin",
      headers: { "X-Requested-With": "XMLHttpRequest" }
    });

    if (response.redirected) {
      window.location.assign(response.url);
      return;
    }

    if (!response.ok) {
      const widget = form.querySelector("[data-turnstile-widget]");
      if (widget?.dataset.widgetId && window.turnstile) {
        window.turnstile.reset(widget.dataset.widgetId);
      }
    }

    const returnedHtml = await response.text();
    const returnedPage = new DOMParser().parseFromString(returnedHtml, "text/html");
    const returnedMessage = returnedPage.querySelector("main#main .flash");
    if (returnedMessage && main) {
      const message = document.importNode(returnedMessage, true);
      message.tabIndex = -1;
      const currentMessage = main.querySelector(".flash");
      if (currentMessage) currentMessage.replaceWith(message);
      else main.prepend(message);
      message.focus();
      if (response.status === 401 || response.status === 429) {
        const passwordField = form.querySelector('input[name="password"]');
        if (passwordField) {
          passwordField.value = "";
          passwordField.focus();
        }
      }
    } else if (!response.ok) {
      throw new Error("The sign-in request could not be completed.");
    }
  } catch (_error) {
    if (main) {
      const message = document.createElement("div");
      message.className = "flash error";
      message.setAttribute("role", "alert");
      message.textContent = "Could not complete sign-in. Check your connection and try again.";
      const currentMessage = main.querySelector(".flash");
      if (currentMessage) currentMessage.replaceWith(message);
      else main.prepend(message);
      message.tabIndex = -1;
      message.focus();
    }
  } finally {
    form.removeAttribute("aria-busy");
    if (submitButton && form.isConnected) {
      submitButton.disabled = false;
      submitButton.textContent = originalLabel;
    }
  }
});
document.addEventListener("click", async (event) => {
  const target = event.target;
  const sizeButton = target.closest("[data-text-size]");
  if (sizeButton) {
    const current = document.documentElement.dataset.textSize || "normal";
    const requested = sizeButton.dataset.textSize;
    const next = requested === "normal" ? "normal"
      : requested === "larger" ? (current === "small" ? "normal" : "large")
      : (current === "large" ? "normal" : "small");
    if (next === "normal") delete document.documentElement.dataset.textSize;
    else document.documentElement.dataset.textSize = next;
  }

  const contrastButton = target.closest("[data-contrast-toggle]");
  if (contrastButton) {
    const enabled = document.body.classList.toggle("high-contrast");
    contrastButton.setAttribute("aria-pressed", String(enabled));
  }

  const toggle = target.closest("[data-password-toggle]");
  if (toggle) {
    const input = document.querySelector(toggle.dataset.passwordToggle);
    if (input) {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      toggle.textContent = show ? "Hide" : "Show";
      toggle.setAttribute("aria-pressed", String(show));
      toggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
    }
  }

  const copyButton = target.closest("[data-copy-target]");
  if (copyButton) {
    const output = document.querySelector(copyButton.dataset.copyTarget);
    const status = document.querySelector("[data-copy-status]");
    if (!output || !status) return;
    try {
      await navigator.clipboard.writeText(output.textContent.trim());
      status.textContent = "Reference ID copied.";
    } catch (_error) {
      status.textContent = "Copy was unavailable. Select the reference ID and copy it manually.";
    }
  }

  if (target.closest("[data-print]")) window.print();
});