// Settings use normal, CSRF-protected form submissions. This script adds
// confirmation, local clipboard controls and browser-only lens preferences.
(() => {
  const status = document.getElementById("settings-status");
  let timeout;
  function notify(message) {
    clearTimeout(timeout);
    status.textContent = message;
    timeout = setTimeout(() => { status.textContent = ""; }, 3200);
  }

  const dialog = document.getElementById("settings-confirm");
  for (const form of document.querySelectorAll("form[data-confirm]")) {
    let confirmed = false;
    form.addEventListener("submit", event => {
      if (confirmed) return;
      event.preventDefault();
      const button = event.submitter || form.querySelector("button");
      document.getElementById("confirm-title").textContent = button.textContent + " · " + form.dataset.name;
      document.getElementById("confirm-info").textContent = form.dataset.confirm;
      document.getElementById("confirm-action").textContent = button.textContent;
      dialog.returnValue = "";
      dialog.onclose = () => {
        if (dialog.returnValue === "confirm") {
          confirmed = true;
          form.requestSubmit(button);
          confirmed = false;
        }
      };
      dialog.showModal();
    });
  }

  for (const button of document.querySelectorAll(".copy-command")) {
    const source = button.parentElement.querySelector("code, input, a[data-share-link]");
    button.hidden = false;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(source.href ?? source.value ?? source.textContent);
        notify("Copied to clipboard");
      } catch {
        // Clipboard writes can be unavailable on non-secure origins.
        if (source instanceof HTMLAnchorElement) {
          window.prompt("Copy this trace link", source.href);
          return;
        } else if (source instanceof HTMLInputElement) {
          source.focus();
          source.select();
        } else {
          const range = document.createRange();
          range.selectNodeContents(source);
          const selection = window.getSelection();
          selection.removeAllRanges();
          selection.addRange(range);
        }
        notify("Clipboard unavailable. Select and copy the text manually.");
      }
    });
  }
  const reveal = document.getElementById("show-value");
  if (reveal) {
    const secret = reveal.parentElement.querySelector("input");
    reveal.hidden = false;
    reveal.addEventListener("click", () => {
      const show = secret.type === "password";
      secret.type = show ? "text" : "password";
      reveal.textContent = show ? "Hide" : "Show";
      reveal.setAttribute("aria-pressed", String(show));
    });
  }

  const options = document.getElementById("connect-options");
  if (options) {
    const command = document.getElementById("connect-command");
    const userCommand = command.querySelector("code").textContent;
    const update = () => {
      const system = document.getElementById("install-mode").value === "system";
      const base = system ? "sudo beacon endpoint connect --system --dashboard-url " + command.dataset.server : userCommand;
      const history = document.getElementById("include-history").checked;
      command.querySelector("code").textContent = base + (history ? "" : " --no-backfill");
    };
    options.hidden = false;
    options.addEventListener("change", update);
    window.addEventListener("pageshow", update);
    update();
  }

  const search = document.getElementById("lens-search");
  if (!search) return;
  const pinned = document.getElementById("lens-pinned");
  const cards = Array.from(document.querySelectorAll(".lens-card"));
  const available = new Set(cards.map(card => card.dataset.id));
  const readPins = () => new Set(readAddedLenses().filter(id => available.has(id)));
  function renderLenses() {
    const ids = readPins();
    const term = search.value.trim().toLowerCase();
    const onlyPinned = pinned.getAttribute("aria-pressed") === "true";
    let matches = 0;
    for (const card of cards) {
      const active = ids.has(card.dataset.id);
      const button = card.querySelector("[data-pin]");
      const title = card.querySelector("h3").textContent;
      const text = [title, card.querySelector("p").textContent, card.dataset.id].join(" ");
      card.hidden = (onlyPinned && !active) || !text.toLowerCase().includes(term);
      if (!card.hidden) matches++;
      button.hidden = false;
      button.textContent = active ? "Pinned" : "Pin to sessions";
      button.setAttribute("aria-label", (active ? "Unpin " : "Pin ") + title);
      button.setAttribute("aria-pressed", String(active));
      button.title = active ? "Remove this tab from sessions" : "Add this tab to sessions";
    }
    document.getElementById("lens-count").textContent = matches + " of " + cards.length + " · " + ids.size + " pinned";
    document.getElementById("lens-empty").hidden = matches !== 0;
  }
  for (const card of cards) {
    card.querySelector("[data-pin]").addEventListener("click", () => {
      const ids = readPins();
      const id = card.dataset.id;
      const add = !ids.has(id);
      if (add) ids.add(id);
      else ids.delete(id);
      writeAddedLenses([...ids]);
      if (readPins().has(id) !== add) notify("Could not save your tabs. Check browser cookies or remove a pin.");
      renderLenses();
      if (card.hidden) pinned.focus();
    });
  }
  pinned.addEventListener("click", () => {
    pinned.setAttribute("aria-pressed", String(pinned.getAttribute("aria-pressed") !== "true"));
    renderLenses();
  });
  search.addEventListener("input", renderLenses);
  document.getElementById("reset-lenses").addEventListener("click", () => {
    search.value = "";
    pinned.setAttribute("aria-pressed", "false");
    renderLenses();
    search.focus();
  });
  document.querySelector(".lens-filters").hidden = false;
  window.addEventListener("pageshow", renderLenses);
  window.addEventListener("focus", renderLenses);
  renderLenses();
})();
