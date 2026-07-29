// app.js — shared, page-agnostic behavior for the CDR Platform shell.
(function () {
  "use strict";

  // Keyboard-activate any element behaving as a button/label trigger
  // (dropzones use <label tabindex="0">, so Space/Enter should open
  // the file picker just like a click).
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const target = event.target;
    if (target && target.classList && target.classList.contains("js-dropzone")) {
      event.preventDefault();
      target.click();
    }
  });
})();
