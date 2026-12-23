/* Restore the saved appearance before first paint (same-origin, CSP-safe). */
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
})()
