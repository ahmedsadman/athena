// Athena UI behaviours. Loaded as an external script (CSP script-src 'self').
(function () {
  "use strict";

  function csrfToken() {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.getAttribute("content") : "";
  }

  function closeDialog() {
    var d = document.getElementById("dialog");
    if (d) d.innerHTML = "";
  }

  function flash(btn, text) {
    if (btn.dataset.copyLabel === undefined) btn.dataset.copyLabel = btn.textContent;
    clearTimeout(btn._copyTimer);
    btn.textContent = text;
    btn.classList.toggle("copied", text === "Copied");
    btn._copyTimer = setTimeout(function () {
      btn.textContent = btn.dataset.copyLabel;
      btn.classList.remove("copied");
    }, 2000);
  }

  // Fetch the value with a CSRF-protected POST (the server audits it).
  // HX-Request makes an expired session answer 401 + HX-Redirect instead of a
  // redirect to the login page, whose HTML must never reach the clipboard.
  function fetchValue(url) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      redirect: "manual",
      headers: { "X-CSRF-Token": csrfToken(), "HX-Request": "true" }
    }).then(function (r) {
      var ct = r.headers.get("Content-Type") || "";
      if (r.status === 401 || r.headers.get("HX-Redirect")) {
        var e = new Error("unauthenticated");
        e.login = r.headers.get("HX-Redirect") || "/login";
        throw e;
      }
      if (!r.ok || r.redirected || r.type === "opaqueredirect" || ct.indexOf("text/plain") !== 0) {
        throw new Error("HTTP " + r.status);
      }
      return r.text();
    });
  }

  function copy(btn) {
    var url = btn.getAttribute("data-copy-url");
    var login = "";
    // Remember an auth failure: clipboard.write reports its own error when
    // the blob promise rejects, so the fetch error would otherwise be lost.
    function value() {
      return fetchValue(url).catch(function (err) {
        if (err && err.login) login = err.login;
        throw err;
      });
    }
    var done;
    if (window.ClipboardItem && navigator.clipboard && navigator.clipboard.write) {
      // Passing a promise keeps the user activation for the async fetch (Safari).
      var blob = value().then(function (t) {
        return new Blob([t], { type: "text/plain" });
      });
      done = navigator.clipboard.write([new ClipboardItem({ "text/plain": blob })]);
    } else if (navigator.clipboard) {
      done = value().then(function (t) {
        return navigator.clipboard.writeText(t);
      });
    } else {
      done = Promise.reject(new Error("clipboard unavailable"));
    }
    done.then(
      function () { flash(btn, "Copied"); },
      function () {
        flash(btn, "Copy failed");
        if (login) window.location.assign(login);
      }
    );
  }

  // Copy text already on the page (the one-time token banner).
  function copyText(btn, el) {
    if (!el || !navigator.clipboard) { flash(btn, "Copy failed"); return; }
    navigator.clipboard.writeText(el.textContent).then(
      function () { flash(btn, "Copied"); },
      function () { flash(btn, "Copy failed"); }
    );
  }

  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!(t instanceof Element)) return;
    var src = t.closest("[data-copy-target]");
    if (src) {
      ev.preventDefault();
      copyText(src, document.getElementById(src.getAttribute("data-copy-target")));
      return;
    }
    var btn = t.closest("[data-copy-url]");
    if (btn) {
      ev.preventDefault();
      copy(btn);
      return;
    }
    if (t.closest("[data-close-dialog]")) {
      ev.preventDefault();
      closeDialog();
      return;
    }
    // A click on the dimmed backdrop itself closes the dialog.
    if (t.classList.contains("scrim") && t.closest("#dialog")) {
      closeDialog();
    }
  });

  // htmx ignores 4xx responses by default. The server answers form and dialog
  // validation failures with 422 plus a re-rendered form carrying an inline
  // error, so swapping 422 in is intentional and applies app-wide. Other
  // error statuses still do not swap.
  // Any other error status is swapped only when the server set HX-Retarget
  // (e.g. "Import expired, upload again", or a settings panel re-rendered
  // with "Invalid credentials"): only responses that opt in explicitly.
  document.addEventListener("htmx:beforeSwap", function (ev) {
    var xhr = ev.detail.xhr;
    if (xhr && (xhr.status === 422 || (xhr.status >= 400 && xhr.getResponseHeader("HX-Retarget")))) {
      ev.detail.shouldSwap = true;
      ev.detail.isError = false;
    }
  });

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") closeDialog();
  });
})();
