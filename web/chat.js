// Enhances the chat demo of pizzini.app. Without this script every page is complete: all ten conversations are listed,
// the attacker switch is a real checkbox, and the "ciphertext" is fixed text. This script only adds tabs, the reveal of
// the messages, the year slider and the sealing animation of the start page. It stores nothing and talks to nobody.
(function () {
  "use strict";
  var root = document.documentElement;
  root.classList.add("js");
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var ALPHA = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ+/";
  function rnd() { return ALPHA.charAt(Math.floor(Math.random() * ALPHA.length)); }

  // ---- reveal the messages of a conversation one after the other ----
  function reveal(panel) {
    var bubbles = panel.querySelectorAll(".b");
    if (reduce) { for (var i = 0; i < bubbles.length; i++) bubbles[i].classList.remove("pending"); return; }
    for (var j = 0; j < bubbles.length; j++) bubbles[j].classList.add("pending");
    var n = 0;
    (function step() {
      if (n >= bubbles.length) return;
      bubbles[n].classList.remove("pending");
      n++;
      setTimeout(step, 650);
    })();
  }

  // ---- demo: tabs, year slider ----
  var demo = document.querySelector("[data-demo]");
  if (demo) {
    var panels = Array.prototype.slice.call(demo.querySelectorAll(".panel"));
    var tabs = document.createElement("div");
    tabs.className = "tabs";
    tabs.setAttribute("role", "tablist");
    tabs.setAttribute("aria-label", demo.getAttribute("data-tabs-aria") || "");
    var buttons = panels.map(function (p, i) {
      var b = document.createElement("button");
      b.type = "button";
      b.setAttribute("role", "tab");
      b.id = "tab-" + p.id;
      b.setAttribute("aria-controls", p.id);
      b.setAttribute("aria-selected", "false");
      b.tabIndex = -1;
      b.textContent = p.getAttribute("data-tab");
      p.setAttribute("role", "tabpanel");
      p.setAttribute("aria-labelledby", b.id);
      b.addEventListener("click", function () { select(i, true); });
      tabs.appendChild(b);
      return b;
    });
    demo.insertBefore(tabs, panels[0]);

    function select(i, focus) {
      panels.forEach(function (p, k) {
        var on = k === i;
        p.hidden = !on;
        buttons[k].setAttribute("aria-selected", on ? "true" : "false");
        buttons[k].tabIndex = on ? 0 : -1;
      });
      reveal(panels[i]);
      if (focus) buttons[i].focus();
    }
    tabs.addEventListener("keydown", function (e) {
      var cur = buttons.indexOf(document.activeElement);
      if (cur < 0) return;
      var next = -1;
      if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (cur + 1) % buttons.length;
      else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (cur - 1 + buttons.length) % buttons.length;
      else if (e.key === "Home") next = 0;
      else if (e.key === "End") next = buttons.length - 1;
      if (next >= 0) { e.preventDefault(); select(next, true); }
    });
    var start = 0;
    var m = /^#chat-(.+)$/.exec(location.hash || "");
    if (m) { panels.forEach(function (p, k) { if (p.id === "chat-" + m[1]) start = k; }); }
    select(start, false);
    window.addEventListener("hashchange", function () {
      var h = /^#chat-(.+)$/.exec(location.hash || "");
      if (h) panels.forEach(function (p, k) { if (p.id === "chat-" + h[1]) select(k, false); });
    });

    // year slider: classical key exchange is "broken" in the assumed year (data-break); Pizzini stays sealed
    var breakYear = parseInt(demo.getAttribute("data-break") || "2033", 10);
    var yes = demo.getAttribute("data-yes") || "Readable", no = demo.getAttribute("data-no") || "Still sealed";
    panels.forEach(function (p) {
      var input = p.querySelector(".yr-in"), out = p.querySelector(".yr-out");
      if (!input) return;
      var recs = p.querySelectorAll(".rec");
      function badge(rec, text) {
        var label = rec.previousElementSibling, s = label && label.querySelector(".rec-state");
        if (label && !s) { s = document.createElement("span"); s.className = "rec-state"; label.appendChild(s); }
        if (s) s.textContent = text;
      }
      function update() {
        var year = parseInt(input.value, 10);
        out.textContent = year;
        for (var i = 0; i < recs.length; i++) {
          var rec = recs[i], code = rec.querySelector("code"), classic = rec.getAttribute("data-mode") === "classic";
          if (!rec.hasAttribute("data-sealed")) rec.setAttribute("data-sealed", code.textContent);
          if (classic && year >= breakYear) {
            code.textContent = rec.getAttribute("data-plain");
            code.setAttribute("aria-hidden", "false");
            if (rec.querySelector(".sr")) rec.querySelector(".sr").hidden = true;
            rec.classList.add("is-readable");
            badge(rec, yes);
          } else {
            code.textContent = rec.getAttribute("data-sealed");
            code.setAttribute("aria-hidden", "true");
            if (rec.querySelector(".sr")) rec.querySelector(".sr").hidden = false;
            rec.classList.remove("is-readable");
            badge(rec, no);
          }
        }
      }
      input.addEventListener("input", update);
      update();
    });
  }

  // ---- start page: messages appear, the newest one is sealed on the wire ----
  var hero = document.querySelector(".phone-hero");
  var wire = document.querySelector(".wire-t");
  if (hero && wire && !reduce) {
    var bubbles = hero.querySelectorAll(".b");
    var plainTexts = Array.prototype.map.call(bubbles, function (b) { return b.textContent; });
    var running = false, visible = true, timer = 0;
    function sealAnim(plain) {
      var steps = 14, k = 0, len = plain.length;
      clearInterval(timer);
      timer = setInterval(function () {
        k++;
        var out = "";
        for (var i = 0; i < len; i++) out += (i / len < 1 - k / steps) ? plain.charAt(i) : rnd();
        wire.textContent = out;
        if (k >= steps) clearInterval(timer);
      }, 60);
    }
    function cycle() {
      if (running) return;
      running = true;
      var n = 0;
      for (var i = 0; i < bubbles.length; i++) bubbles[i].classList.add("pending");
      (function step() {
        if (!visible || document.visibilityState === "hidden") { setTimeout(step, 1000); return; }
        if (n < bubbles.length) {
          bubbles[n].classList.remove("pending");
          sealAnim(plainTexts[n]);
          n++;
          setTimeout(step, 2600);
        } else {
          setTimeout(function () { running = false; cycle(); }, 6000);
        }
      })();
    }
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (es) { visible = es[0].isIntersecting; }).observe(hero);
    }
    cycle();
  }
})();
