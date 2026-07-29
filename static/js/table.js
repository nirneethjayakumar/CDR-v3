// table.js — client-side search, column sort, and risk filtering for
// data tables. Operates purely on already-rendered <tr> elements, so
// it requires no new backend endpoints and cannot change what data is
// shown, only how it is filtered/ordered within what the server sent.
(function () {
  "use strict";

  // ---- Scan history: search + risk filter + column sort ----
  const scanTable = document.getElementById("scan-table");
  if (scanTable) {
    const searchInput = document.querySelector(".js-table-search");
    const riskFilter = document.querySelector(".js-risk-filter");
    const tbody = scanTable.tBodies[0];
    const rows = Array.from(tbody.rows);

    function applyFilters() {
      const query = (searchInput && searchInput.value || "").trim().toLowerCase();
      const risk = (riskFilter && riskFilter.value) || "";

      rows.forEach((row) => {
        const text = row.textContent.toLowerCase();
        const matchesQuery = !query || text.includes(query);
        const matchesRisk = !risk || row.dataset.risk === risk;
        row.style.display = matchesQuery && matchesRisk ? "" : "none";
      });
    }

    if (searchInput) searchInput.addEventListener("input", applyFilters);
    if (riskFilter) riskFilter.addEventListener("change", applyFilters);

    scanTable.querySelectorAll("th.sortable").forEach((th, colIndex) => {
      th.addEventListener("click", () => {
        const currentlyAsc = th.classList.contains("is-active") && th.dataset.dir !== "desc";
        scanTable.querySelectorAll("th.sortable").forEach((other) => {
          other.classList.remove("is-active");
          delete other.dataset.dir;
        });
        th.classList.add("is-active");
        th.dataset.dir = currentlyAsc ? "desc" : "asc";
        const dir = currentlyAsc ? -1 : 1;

        const sorted = rows.slice().sort((a, b) => {
          const aText = a.cells[colIndex].textContent.trim().toLowerCase();
          const bText = b.cells[colIndex].textContent.trim().toLowerCase();
          const aNum = parseFloat(aText);
          const bNum = parseFloat(bText);
          if (!isNaN(aNum) && !isNaN(bNum)) return (aNum - bNum) * dir;
          return aText.localeCompare(bText) * dir;
        });

        sorted.forEach((row) => tbody.appendChild(row));
      });
    });
  }

  // ---- IOC tables: simple search ----
  document.querySelectorAll(".js-ioc-search").forEach((input) => {
    input.addEventListener("input", () => {
      const table = document.getElementById(input.dataset.target);
      if (!table) return;
      const query = input.value.trim().toLowerCase();
      Array.from(table.tBodies[0].rows).forEach((row) => {
        row.style.display = !query || row.textContent.toLowerCase().includes(query) ? "" : "none";
      });
    });
  });
})();
