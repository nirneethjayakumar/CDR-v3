// upload.js — drag-and-drop, file preview list, and submit progress
// indication for the Upload Center forms on the dashboard.
//
// This intentionally does NOT change how files are submitted: each
// form still POSTs multipart/form-data to its existing Flask route
// exactly as before (native browser form submission). The JS here is
// purely presentational — it improves the experience of selecting
// files and gives visible feedback while the upload/scan is in
// flight, without altering the request itself.
(function () {
  "use strict";

  function formatSize(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(1) + " MB";
  }

  function renderFileList(listEl, files) {
    listEl.innerHTML = "";
    Array.from(files)
      .slice(0, 8)
      .forEach((file) => {
        const pill = document.createElement("div");
        pill.className = "file-pill";
        const name = document.createElement("span");
        name.textContent = file.webkitRelativePath || file.name;
        const size = document.createElement("span");
        size.className = "cell-mono";
        size.textContent = formatSize(file.size);
        pill.append(name, size);
        listEl.appendChild(pill);
      });
    if (files.length > 8) {
      const more = document.createElement("div");
      more.className = "file-pill";
      more.textContent = `+ ${files.length - 8} more file(s)`;
      listEl.appendChild(more);
    }
  }

  document.querySelectorAll(".js-upload-form").forEach((form) => {
    const dropzone = form.querySelector(".js-dropzone");
    const input = form.querySelector(".js-file-input");
    const fileList = form.querySelector(".js-file-list");
    const progress = form.querySelector(".js-progress");
    const progressFill = progress ? progress.querySelector(".fill") : null;

    if (!dropzone || !input) return;

    input.addEventListener("change", () => {
      renderFileList(fileList, input.files);
    });

    ["dragenter", "dragover"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add("is-dragover");
      });
    });

    ["dragleave", "drop"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove("is-dragover");
      });
    });

    dropzone.addEventListener("drop", (e) => {
      const dropped = e.dataTransfer && e.dataTransfer.files;
      if (dropped && dropped.length && !input.hasAttribute("webkitdirectory")) {
        input.files = dropped;
        renderFileList(fileList, input.files);
      }
    });

    form.addEventListener("submit", () => {
      if (!input.files || input.files.length === 0) return;
      if (progress && progressFill) {
        progress.style.display = "block";
        // Indeterminate-feeling progress: animate toward 90% while the
        // browser uploads, since we have no server-sent progress events
        // without changing the existing plain form-submit endpoints.
        let pct = 0;
        const timer = setInterval(() => {
          pct = Math.min(pct + 10, 90);
          progressFill.style.width = pct + "%";
          if (pct >= 90) clearInterval(timer);
        }, 150);
      }
      const submitBtn = form.querySelector("button[type=submit]");
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Uploading…";
      }
    });
  });
})();
