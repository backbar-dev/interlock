// panel.js is the demonstration build's one script, served from this host
// by Subresource Integrity under a script-src that names it exactly. It
// does two things, and the pages work without it:
//
//   - On the sign-in page, choosing an account fills the address field with
//     the account's address, as a visitor would type it. The field has no
//     name and is never sent: the server takes the account from the choice.
//   - On the code page, selecting the code in the inbox panel fills the code
//     field, which code.js then sends as if the code had been typed.
//     Without this script, the code's own button sends the code.
//
// It reads nothing but the page, sends nothing anywhere itself, and listens
// for no message.
(function () {
  "use strict";

  function fillAddress() {
    var row = document.getElementById("demo-address-row");
    var field = document.getElementById("demo-address");
    if (!row || !field) return;
    var choices = document.querySelectorAll('input[type="radio"][name="as"][data-address]');
    function show() {
      for (var i = 0; i < choices.length; i++) {
        if (choices[i].checked) {
          field.value = choices[i].getAttribute("data-address") || "";
          row.hidden = false;
          return;
        }
      }
    }
    for (var j = 0; j < choices.length; j++) choices[j].addEventListener("change", show);
    show();
  }

  function enterCode() {
    var field = document.getElementById("code");
    var form = document.getElementById("code-form");
    var buttons = document.querySelectorAll("button[data-code]");
    if (!field || !form) return;
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].addEventListener("click", function (ev) {
        var code = this.getAttribute("data-code") || "";
        if (!/^\d+$/.test(code)) return;
        ev.preventDefault();
        field.value = code;
        field.focus();
        // code.js sends the form once the field holds the whole code; if
        // it is not running, the form is sent here.
        field.dispatchEvent(new Event("input", { bubbles: true }));
        if (!field.closest(".otp")) {
          if (form.requestSubmit) form.requestSubmit();
          else form.submit();
        }
      });
    }
  }

  function start() {
    fillAddress();
    enterCode();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
