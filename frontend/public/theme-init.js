(function () {
  var root = document.documentElement;
  if (!root) return;

  var pathname = "";
  try {
    pathname = (window.location && window.location.pathname) || "";
  } catch (e) {
    pathname = "";
  }

  var isDashboard = /^\/+dashboard\/?$/i.test(pathname);
  var theme = "light";
  var bg = "#f6f6f4";

  if (isDashboard) {
    var savedDashboard = null;
    try {
      savedDashboard =
        window.localStorage && window.localStorage.getItem("pp-dashboard-theme");
    } catch (e) {
      savedDashboard = null;
    }
    theme = savedDashboard === "light" ? "light" : "dark";
    bg = theme === "light" ? "#f4f7fb" : "#030a16";
    root.dataset.dashboardTheme = theme;
  } else {
    delete root.dataset.dashboardTheme;
    var saved = null;
    try {
      saved = window.localStorage && window.localStorage.getItem("pp-theme");
    } catch (e) {
      saved = null;
    }
    if (saved === "dark" || saved === "light") {
      theme = saved;
    } else {
      var prefersDark = false;
      try {
        prefersDark = !!(
          window.matchMedia &&
          window.matchMedia("(prefers-color-scheme: dark)").matches
        );
      } catch (e) {
        prefersDark = false;
      }
      theme = prefersDark ? "dark" : "light";
    }
    bg = theme === "dark" ? "#111111" : "#f6f6f4";
  }

  root.dataset.theme = theme;
  root.style.colorScheme = theme;
  root.style.backgroundColor = bg;

  try {
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", bg);
  } catch (e) {
    // ignore DOM query failures in restricted environments
  }
})();
