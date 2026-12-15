(function () {
  const destinations = [
    ["index.html#/", "Practice", "P"],
    ["practice.html", "SentinelDesk", "SD"],
    ["qbank.html", "Question bank", "QB"],
    ["workbench.html", "Workbench", "WB"],
    ["specialist.html", "Specialist tracks", "SP"],
    ["grc_lab.html", "GRC Lab", "GRC"],
    ["study.html", "Study Center", "SC"],
    ["foundations.html", "Foundations", "F"],
    ["labs.html", "Training files", "TF"],
    ["index.html#/search", "Course search", "S"],
    ["study.html#/knowledge", "Notes & bookmarks", "N"]
  ];
  const linksHost = document.querySelector(".topnav") || document.querySelector(".fw .top, .lw .top");
  if (!linksHost) return;

  function resolved(href) {
    return new URL(href, location.href);
  }
  function pathIsPresent(href) {
    const target = resolved(href);
    return Array.from(linksHost.querySelectorAll("a")).some(function (a) {
      const current = resolved(a.getAttribute("href"));
      return current.pathname === target.pathname && current.hash === target.hash;
    });
  }
  destinations.forEach(function (item) {
    if (pathIsPresent(item[0])) return;
    const a = document.createElement("a");
    a.href = item[0];
    a.textContent = item[1];
    const more = linksHost.querySelector(".nav-more-p"); // grouped bars: extra links go in the More menu
    if (!more) a.className = "ext";
    (more || linksHost).appendChild(a);
  });
  if (/workbench\.html$/i.test(location.pathname)) {
    const detectionLink = linksHost.querySelector('a[href="#/det"]');
    if (detectionLink) detectionLink.textContent = "Detection lab";
  }

  let mobile = document.querySelector(".mnav");
  if (!mobile) {
    mobile = document.createElement("nav");
    mobile.className = "mnav site-mnav";
    document.body.appendChild(mobile);
  } else {
    mobile.classList.add("site-mnav");
  }
  mobile.setAttribute("aria-label", "Primary site navigation");

  const entries = [];
  const seen = new Set();
  function addEntry(href, label, mark) {
    const key = resolved(href).href;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push({ href: href, label: label, mark: mark });
  }
  destinations.forEach(function (item) {
    addEntry(item[0], item[1], item[2]);
  });
  linksHost.querySelectorAll("a").forEach(function (a) {
    const href = a.getAttribute("href");
    if (!href) return;
    if (href === "#/") return;
    const label = a.textContent.trim();
    addEntry(href, label, label.slice(0, 2).toUpperCase());
  });

  const core = destinations.slice(0, 3);
  const coreHrefs = new Set(core.map(function (item) { return resolved(item[0]).href; }));
  const more = entries.filter(function (item) {
    const target = resolved(item.href);
    if (coreHrefs.has(target.href)) return false;
    return !core.slice(1).some(function (primary) {
      return primary[1] === item.label && resolved(primary[0]).pathname === target.pathname;
    });
  });
  function isActive(item) {
    const target = resolved(item.href);
    if (target.pathname !== location.pathname) return false;
    if (!target.hash || target.hash === "#" || target.hash === "#/") return true;
    return location.hash === target.hash || location.hash.startsWith(target.hash + "/");
  }
  function renderMobile() {
    const activeMore = more.some(isActive);
    mobile.innerHTML = core.map(function (item) {
      return '<a href="' + item[0] + '"' + (isActive({ href: item[0] }) ? ' aria-current="page"' : "") + '><span class="site-nav-icon" aria-hidden="true">' + item[2] + '</span>' + item[1] + '</a>';
    }).join("") +
      '<button class="site-more-toggle' + (activeMore ? " has-active" : "") + '" type="button" aria-expanded="false" aria-controls="siteMoreMenu" aria-label="More site pages"><span class="site-nav-icon" aria-hidden="true">···</span>More</button>';
    let menu = document.getElementById("siteMoreMenu");
    if (!menu) {
      menu = document.createElement("div");
      menu.id = "siteMoreMenu";
      document.body.appendChild(menu);
    }
    menu.className = "site-more-menu";
    menu.hidden = true;
    menu.innerHTML = '<nav aria-label="More site pages">' + more.map(function (item) {
      return '<a href="' + item.href + '"' + (isActive(item) ? ' aria-current="page"' : "") + '><span class="site-nav-icon" aria-hidden="true">' + item.mark + '</span>' + item.label + '</a>';
    }).join("") + '</nav>';
    const toggle = mobile.querySelector(".site-more-toggle");
    toggle.onclick = function () {
      const open = toggle.getAttribute("aria-expanded") !== "true";
      toggle.setAttribute("aria-expanded", String(open));
      menu.hidden = !open;
      if (open) {
        const firstLink = menu.querySelector("a");
        if (firstLink) firstLink.focus();
      }
    };
    menu.onclick = function (event) {
      if (event.target.closest("a")) {
        menu.hidden = true;
        toggle.setAttribute("aria-expanded", "false");
      }
    };
  }
  window.refreshSiteMobileNav = renderMobile;
  renderMobile();
  document.addEventListener("click", function (event) {
    const menu = document.getElementById("siteMoreMenu");
    const toggle = mobile.querySelector(".site-more-toggle");
    if (menu && toggle && !menu.hidden && !menu.contains(event.target) && !mobile.contains(event.target)) {
      menu.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
    }
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      const toggle = mobile.querySelector(".site-more-toggle");
      const menu = document.getElementById("siteMoreMenu");
      if (toggle && menu && !menu.hidden) {
        menu.hidden = true;
        toggle.setAttribute("aria-expanded", "false");
        toggle.focus();
      }
    }
  });
})();
