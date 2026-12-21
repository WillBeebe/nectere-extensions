/* 17 Nectere Extensions (The instrument case) — standalone catalog & theme controller. */
(function () {
  "use strict";

  var THEME_KEY = "nectere-extensions.theme.v1";
  var root = document.documentElement;

  function safeGet(k) {
    try { return window.localStorage.getItem(k); } catch (_e) { return null; }
  }
  function safeSet(k, v) {
    try { window.localStorage.setItem(k, v); } catch (_e) {}
  }

  function applyTheme(theme, persist) {
    var next = theme === "dark" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    if (persist) {
      root.setAttribute("data-cid-user-theme", "true");
      safeSet(THEME_KEY, next);
    }
    var btns = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < btns.length; i++) {
      btns[i].textContent = next === "dark" ? "Light mode" : "Dark mode";
      btns[i].setAttribute("aria-pressed", String(next === "dark"));
      btns[i].setAttribute("aria-label", next === "dark" ? "Switch to light machined putty theme" : "Switch to dark gunmetal theme");
    }
  }

  var saved = safeGet(THEME_KEY);
  if (saved === "dark") {
    root.setAttribute("data-theme", "dark");
    root.setAttribute("data-cid-user-theme", "true");
  } else {
    root.setAttribute("data-theme", "light");
  }

  function boot() {
    applyTheme(root.getAttribute("data-theme") === "dark" ? "dark" : "light", false);

    var toggles = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < toggles.length; i++) {
      toggles[i].addEventListener("click", function () {
        var cur = root.getAttribute("data-theme") === "dark" ? "dark" : "light";
        applyTheme(cur === "dark" ? "light" : "dark", true);
      });
    }

    // Copy setup brief
    var briefBtn = document.querySelector("[data-brief]");
    var briefField = document.getElementById("agent-instructions");
    var briefStatus = document.getElementById("cid-ext-copy-status");
    if (briefBtn && briefField) {
      briefBtn.addEventListener("click", function (ev) {
        ev.preventDefault();
        var text = briefField.value || "";
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            if (briefStatus) briefStatus.textContent = "Copied setup brief";
          }, function () {
            briefField.hidden = false;
            briefField.select();
            if (briefStatus) briefStatus.textContent = "Selected — press Ctrl/Cmd+C";
          });
        } else {
          briefField.hidden = false;
          briefField.select();
          if (briefStatus) briefStatus.textContent = "Selected — press Ctrl/Cmd+C";
        }
      });
    }

    // Filterable catalog of all 16 signed packages
    var cards = Array.prototype.slice.call(document.querySelectorAll("[data-pkg-name]"));
    var capBtns = Array.prototype.slice.call(document.querySelectorAll("[data-filter-cap]"));
    var waveBtns = Array.prototype.slice.call(document.querySelectorAll("[data-filter-wave]"));
    var searchEl = document.getElementById("cid-ext-search");
    var countEl = document.getElementById("cid-ext-count");
    var emptyEl = document.getElementById("cid-ext-empty");
    var resetBtns = Array.prototype.slice.call(document.querySelectorAll("[data-ext-reset]"));

    var activeCap = "all";
    var activeWave = "all";

    function applyFilters() {
      var q = (searchEl && searchEl.value || "").trim().toLowerCase();
      var shown = 0;
      cards.forEach(function (card) {
        var cap = card.getAttribute("data-pkg-cap") || "";
        var wave = card.getAttribute("data-pkg-wave") || "";
        var hay = (card.textContent || "").toLowerCase();
        var matchCap = activeCap === "all" || cap === activeCap;
        var matchWave = activeWave === "all" || wave === activeWave;
        var matchQ = !q || hay.indexOf(q) !== -1;
        var ok = matchCap && matchWave && matchQ;
        card.hidden = !ok;
        if (ok) shown += 1;
      });
      if (countEl) {
        countEl.textContent = "Showing " + shown + " of " + cards.length + " signed packages";
      }
      if (emptyEl) {
        emptyEl.hidden = shown > 0;
      }
    }

    capBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        activeCap = b.getAttribute("data-filter-cap") || "all";
        capBtns.forEach(function (x) {
          x.setAttribute("aria-pressed", String(x === b));
        });
        applyFilters();
      });
    });

    waveBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        activeWave = b.getAttribute("data-filter-wave") || "all";
        waveBtns.forEach(function (x) {
          x.setAttribute("aria-pressed", String(x === b));
        });
        applyFilters();
      });
    });

    if (searchEl) {
      searchEl.addEventListener("input", applyFilters);
    }

    resetBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        activeCap = "all";
        activeWave = "all";
        if (searchEl) searchEl.value = "";
        capBtns.forEach(function (x) {
          x.setAttribute("aria-pressed", String(x.getAttribute("data-filter-cap") === "all"));
        });
        waveBtns.forEach(function (x) {
          x.setAttribute("aria-pressed", String(x.getAttribute("data-filter-wave") === "all"));
        });
        applyFilters();
      });
    });

    // Highlight matching witness package when user selects a hero instrument-case slot
    var HERO_MAP = [
      "zero-token-gate-witness",
      "speculum-repro-witness",
      "conspectus-checkpoint-witness"
    ];
    function highlightSlot(idx) {
      var target = HERO_MAP[idx] || "";
      cards.forEach(function (card) {
        var matched = card.getAttribute("data-pkg-name") === target;
        card.classList.toggle("is-featured", matched);
        var slotTag = card.querySelector("[data-slot-match]");
        if (slotTag) slotTag.hidden = !matched;
      });
    }
    highlightSlot(1);
    document.addEventListener("catena:identity-state", function (ev) {
      if (!ev || !ev.detail || ev.detail.slug !== "nectere-extensions") return;
      highlightSlot(ev.detail.state);
    });

    // Build / sign CLI switcher
    var cmdBtns = Array.prototype.slice.call(document.querySelectorAll("[data-nx-cmd]"));
    var cmdPanels = Array.prototype.slice.call(document.querySelectorAll("[data-nx-cmd-panel]"));
    cmdBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        var id = b.getAttribute("data-nx-cmd");
        cmdBtns.forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
        cmdPanels.forEach(function (p) { p.hidden = p.getAttribute("data-nx-cmd-panel") !== id; });
      });
    });

    applyFilters();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
