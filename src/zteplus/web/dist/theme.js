/* Restore saved theme and declarative appearance before first paint (same-origin, CSP-safe). */
;(function () {
  var mode = 'system'
  try {
    var saved = localStorage.getItem('zteplus-theme')
    if (saved === 'light' || saved === 'dark') mode = saved
  } catch (error) {}
  var root = document.documentElement
  var dark = mode === 'dark' || (mode === 'system' && matchMedia('(prefers-color-scheme: dark)').matches)
  root.dataset.theme = dark ? 'dark' : 'light'
  var colors = { light: '#f1f2f4', dark: '#111214' }
  document.querySelectorAll('meta[name="theme-color"]').forEach(function (meta) {
    if (mode === 'system') {
      meta.setAttribute('content', colors[meta.dataset.scheme || 'light'])
    } else {
      meta.removeAttribute('media')
      meta.setAttribute('content', colors[dark ? 'dark' : 'light'])
    }
  })
  try {
    var raw = localStorage.getItem('zteplus-appearance-v1')
    if (!raw || raw.length > 2048) return
    var cfg = JSON.parse(raw)
    if (!cfg || typeof cfg !== 'object' || cfg.v !== 1) return
    if (/^(jade|indigo|amber|graphite|custom)$/.test(cfg.skin)) root.dataset.skin = cfg.skin
    if (/^(sharp|round)$/.test(cfg.radius)) root.dataset.radius = cfg.radius
    if (cfg.density === 'compact') root.dataset.density = 'compact'
    if (cfg.surface === 'glass') root.dataset.surface = 'glass'
    if (cfg.skin === 'custom' && cfg.accent && typeof cfg.accent === 'object') {
      var hex = dark ? cfg.accent.dark : cfg.accent.light
      if (typeof hex === 'string' && /^#[0-9a-fA-F]{6}$/.test(hex)) {
        var c = hex.toUpperCase()
        var ch = function (i) {
          var v = parseInt(c.slice(i, i + 2), 16) / 255
          return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)
        }
        var lum = 0.2126 * ch(1) + 0.7152 * ch(3) + 0.0722 * ch(5)
        root.dataset.accent = c
        root.style.setProperty('--primary', c)
        root.style.setProperty('--on-primary', 1.05 / (lum + 0.05) >= (lum + 0.05) / 0.056 ? '#FFFFFF' : '#061526')
      }
    }
  } catch (error) {}
})()
