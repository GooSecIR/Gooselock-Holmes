(function () {
  function esc(s) {
    if (s === null || s === undefined) return "";
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }
  function badge(sev) {
    var s = esc((sev || "info").toLowerCase());
    return '<span class="badge ' + s + '">' + s + "</span>";
  }
  function truncate(s, n) {
    s = s === null || s === undefined ? "" : String(s);
    return s.length > n ? s.slice(0, n - 1) + "…" : s;
  }

  /**
   * Create a remote-paginated Tabulator table.
   * options.params: base query params sent on every request (mutate via table.dfirParams).
   */
  function dfirTable(selector, url, columns, options) {
    options = options || {};
    var paramsRef = options.params || {};
    var opts = {
      layout: "fitColumns",
      placeholder: options.placeholder || "No rows",
      pagination: true,
      paginationMode: "remote",
      sortMode: "remote",
      filterMode: "remote",
      paginationSize: options.paginationSize || 50,
      paginationSizeSelector: [25, 50, 100, 200, 500],
      ajaxURL: url,
      ajaxRequestFunc: function (url, config, params) {
        var qs = new URLSearchParams();
        qs.set("page", params.page || 1);
        qs.set("size", params.size || options.paginationSize || 50);
        var sorters = (params.sorters && params.sorters.length) ? params.sorters : (params.sort || []);
        var filters = (params.filters && params.filters.length) ? params.filters : (params.filter || []);
        if (sorters && sorters.length) {
          qs.set("sorters", JSON.stringify(sorters));
        }
        if (filters && filters.length) {
          qs.set("filters", JSON.stringify(filters));
        }
        Object.keys(paramsRef).forEach(function (k) {
          var v = paramsRef[k];
          if (v !== undefined && v !== null && v !== "") qs.set(k, v);
        });
        return fetch(url + "?" + qs.toString(), { headers: { Accept: "application/json" } })
          .then(function (r) {
            if (!r.ok) throw new Error("HTTP " + r.status);
            return r.json();
          })
          .then(function (resp) {
            return {
              data: resp.data || [],
              last_page: resp.last_page || 1,
              last_row: resp.last_row != null ? resp.last_row : (resp.data || []).length,
            };
          });
      },
      ajaxResponse: function (url, params, response) { return response; },
      columns: columns,
      initialSort: options.initialSort || [],
    };
    var rowClick = options.rowClick || null;
    if (options.extra) {
      var extra = Object.assign({}, options.extra);
      if (typeof extra.rowClick === "function") rowClick = extra.rowClick;
      delete extra.rowClick;
      Object.assign(opts, extra);
    }
    var tbl = new Tabulator(selector, opts);
    if (typeof rowClick === "function") tbl.on("rowClick", rowClick);
    tbl.dfirParams = paramsRef;
    tbl.dfirRefresh = function (opts) {
      opts = opts || {};
      try {
        var beforePage = tbl.getPage ? (tbl.getPage() || 1) : 1;
        var targetPage = opts.resetPage === false ? beforePage : 1;
        if (targetPage !== beforePage && tbl.setPage) {
          tbl.setPage(targetPage);
        } else if (tbl.replaceData) {
          // setPage(1) is a no-op when already on page 1; force a reload.
          tbl.replaceData();
        } else if (tbl.setPage) {
          tbl.setPage(targetPage);
        } else if (tbl.setData) {
          tbl.setData();
        }
      } catch (e) {
        try { tbl.replaceData ? tbl.replaceData() : tbl.setPage(1); } catch (e2) {}
      }
    };
    return tbl;
  }

  /**
   * Show/hide columns based on window width.
   * rules: [{field:"src_ip", minWidth:1150}, ...]
   */
  function autoHideColumns(tbl, rules) {
    if (!rules || !rules.length) return;
    function setVisible(field, show) {
      try {
        var col = tbl.getColumn(field);
        if (!col) return;
        if (show) {
          if (tbl.showColumn) tbl.showColumn(field); else col.show();
        } else {
          if (tbl.hideColumn) tbl.hideColumn(field); else col.hide();
        }
      } catch (e) {}
    }
    function apply() {
      var w = window.innerWidth || document.documentElement.clientWidth || 1280;
      rules.forEach(function (r) {
        setVisible(r.field, w >= (r.minWidth || 0));
      });
    }
    apply();
    var timer = null;
    window.addEventListener("resize", function () {
      clearTimeout(timer);
      timer = setTimeout(apply, 120);
    });
  }

  window.dfirEsc = esc;
  window.dfirBadge = badge;
  window.dfirTruncate = truncate;
  window.dfirTable = dfirTable;
  window.dfirAutoHide = autoHideColumns;
})();
