// Search, list switching and the badge builder. The page works without it.
(function () {
  "use strict";
  var SITE = "https://beydemirfurkan.github.io/y2q/";
  var search = document.getElementById("search");
  if (!search) return;

  var buttons = document.querySelectorAll(".lists button");
  var wraps = document.querySelectorAll(".table-wrap");
  var empty = document.querySelector(".find .empty");
  var current = document.querySelector(".table-wrap").dataset.list;

  function show(list) {
    current = list;
    buttons.forEach(function (b) { b.setAttribute("aria-pressed", String(b.dataset.list === list)); });
    wraps.forEach(function (w) { w.hidden = w.dataset.list !== list; });
    filter();
  }

  function filter() {
    var query = search.value.trim().toLowerCase();
    var wrap = document.querySelector('.table-wrap[data-list="' + current + '"]');
    var shown = 0;
    wrap.querySelectorAll("tbody tr").forEach(function (row) {
      var match = !query || row.dataset.domain.indexOf(query) !== -1;
      row.hidden = !match;
      if (match) shown++;
    });
    empty.hidden = shown > 0;
    document.querySelectorAll(".find .query").forEach(function (q) { q.textContent = query; });
  }

  buttons.forEach(function (b) { b.addEventListener("click", function () { show(b.dataset.list); }); });
  search.addEventListener("input", filter);

  // A square in a mosaic links to its row: open the right list and scroll there.
  function follow() {
    var id = decodeURIComponent(location.hash.slice(1));
    var row = id && document.getElementById(id);
    if (!row || row.tagName !== "TR") return;
    search.value = "";
    show(row.closest(".table-wrap").dataset.list);
    document.querySelectorAll("tr.found").forEach(function (r) { r.classList.remove("found"); });
    row.classList.add("found");
    row.scrollIntoView({ block: "center" });
  }
  window.addEventListener("hashchange", follow);
  follow();

  // Badge builder, on the home page: only domains in the lists have a badge.
  var input = document.getElementById("badge-domain");
  if (!input) return;
  var result = document.querySelector(".badge-result");
  var missing = document.querySelector(".badge-missing");
  var code = document.querySelector(".badge-code");
  var preview = document.querySelector(".badge-preview");
  var copy = document.querySelector("button.copy");
  var known = {};
  document.querySelectorAll("tbody tr").forEach(function (row) {
    known[row.dataset.domain] = row.id;
  });

  input.addEventListener("input", function () {
    var domain = input.value.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    missing.querySelector(".query").textContent = domain;
    if (!domain) { result.hidden = true; missing.hidden = true; return; }
    if (!known[domain]) { result.hidden = true; missing.hidden = false; return; }
    var json = SITE + "badge/" + domain + ".json";
    var image = "https://img.shields.io/endpoint?url=" + encodeURIComponent(json);
    code.textContent = "[![y2q](" + image + ")](" + SITE + "#" + known[domain] + ")";
    preview.src = image;
    preview.alt = "y2q badge for " + domain;
    copy.textContent = "Copy Markdown";
    result.hidden = false;
    missing.hidden = true;
  });

  copy.addEventListener("click", function () {
    navigator.clipboard.writeText(code.textContent).then(function () { copy.textContent = "Copied"; });
  });
})();
