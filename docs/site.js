(() => {
  "use strict";

  // Mobile navigation
  const toggle = document.querySelector(".nav-toggle");
  const nav = document.getElementById("site-nav");
  if (toggle && nav) {
    toggle.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      toggle.setAttribute("aria-expanded", String(open));
    });
    nav.addEventListener("click", (event) => {
      if (event.target instanceof HTMLAnchorElement) {
        nav.classList.remove("open");
        toggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  // Code tabs
  const tabs = Array.from(document.querySelectorAll(".code-tab"));
  const panels = Array.from(document.querySelectorAll(".code-panel"));
  const selectTab = (name) => {
    tabs.forEach((tab) => {
      const active = tab.dataset.tab === name;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", String(active));
    });
    panels.forEach((panel) => {
      panel.classList.toggle("active", panel.dataset.panel === name);
    });
  };
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => selectTab(tab.dataset.tab || "ps"));
  });

  // Copy the visible code panel
  const copyButton = document.querySelector("[data-copy]");
  if (copyButton) {
    copyButton.addEventListener("click", async () => {
      const panel = document.querySelector(".code-panel.active code");
      if (!panel) return;
      const text = panel.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        copyButton.textContent = "Copied";
      } catch {
        copyButton.textContent = "Copy failed";
      }
      window.setTimeout(() => { copyButton.textContent = "Copy"; }, 1600);
    });
  }

  // Screenshot lightbox
  const dialog = document.getElementById("lightbox");
  const image = document.getElementById("lightbox-image");
  const caption = document.getElementById("lightbox-caption");
  if (dialog && image && caption && typeof dialog.showModal === "function") {
    document.querySelectorAll("[data-lightbox]").forEach((link) => {
      link.addEventListener("click", (event) => {
        event.preventDefault();
        const target = link.getAttribute("href");
        if (!target) return;
        image.src = target;
        image.alt = link.getAttribute("data-lightbox") || "";
        caption.textContent = link.getAttribute("data-lightbox") || "";
        dialog.showModal();
      });
    });
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  }
})();
