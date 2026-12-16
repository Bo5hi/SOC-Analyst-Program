(function () {
  var views = { today: window.renderToday, console: window.renderConsole, search: window.renderSearch, exam: window.renderExam, portfolio: window.renderPortfolio };
  var main = document.getElementById('main');

  function banner() {
    var b = document.getElementById('banner');
    if (SOC.preview) { b.textContent = 'Instructor preview: progress is saved in this browser only.'; b.hidden = false; }
    else if (!SOC.cloud) { b.textContent = 'Progress is saved on this device only right now. It will sync once the connection to MCCoE is restored.'; b.hidden = false; }
    else b.hidden = true;
  }
  SOC.onCloudChange = banner;

  function route() {
    var v = (location.hash || '#today').slice(1).split('?')[0];
    if (window.SOC_TOOLS && (v === 'tools' || v.indexOf('tool/') === 0)) {
      document.querySelectorAll('.nav a').forEach(function (a) { a.classList.toggle('active', a.dataset.view === 'tools'); });
      var t = SOC_TOOLS.parseHash(location.hash);
      if (t) SOC_TOOLS.renderTool(main, t.id, t.params); else SOC_TOOLS.renderHome(main);
      return;
    }
    if (!views[v]) v = 'today';
    document.querySelectorAll('.nav a').forEach(function (a) { a.classList.toggle('active', a.dataset.view === v); });
    views[v](main);
  }

  function startApp() {
    document.getElementById('login').hidden = true;
    document.getElementById('app').hidden = false;
    document.getElementById('user-name').textContent = SOC.user.name;
    main.innerHTML = '<p class="muted loading">Loading your progress…</p>';
    SOC.load(function () {
      banner();
      route();
    });
  }

  function showLogin() {
    document.getElementById('app').hidden = true;
    document.getElementById('login').hidden = false;
    document.getElementById('login-name').focus();
  }

  document.getElementById('login-form').addEventListener('submit', function (e) {
    e.preventDefault();
    var name = document.getElementById('login-name').value.trim();
    var pass = document.getElementById('login-pass').value.trim();
    var msg = document.getElementById('login-msg'), btn = document.getElementById('login-btn');
    msg.textContent = 'Signing in…';
    btn.disabled = true;
    SOC.login(name, pass, function (err) {
      btn.disabled = false;
      if (err) { msg.textContent = err; return; }
      msg.textContent = '';
      startApp();
    });
  });

  var themeBtn = document.getElementById('theme-toggle');
  function showTheme() {
    var dark = document.documentElement.getAttribute('data-theme') === 'dark';
    themeBtn.textContent = dark ? 'Light mode' : 'Dark mode';
    themeBtn.setAttribute('aria-pressed', dark ? 'true' : 'false');
  }
  themeBtn.onclick = function () {
    var dark = document.documentElement.getAttribute('data-theme') !== 'dark';
    if (dark) document.documentElement.setAttribute('data-theme', 'dark');
    else document.documentElement.removeAttribute('data-theme');
    try { localStorage.setItem('soc_theme', dark ? 'dark' : 'light'); } catch (e) {}
    showTheme();
  };
  showTheme();

  document.getElementById('signout').onclick = function () {
    if (SOC.user && SOC.data) SOC.save();
    SOC.signOut();
    setTimeout(function () { location.replace(location.pathname); }, 300);
  };

  window.addEventListener('hashchange', function () { if (SOC.user) { window.scrollTo(0, 0); route(); } });

  if (SOC.restoreSession()) startApp(); else showLogin();
})();
