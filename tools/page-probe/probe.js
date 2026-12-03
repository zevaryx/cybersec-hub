// Injected first in <head>: collects JS errors, then after load reports horizontal overflow.
(function () {
  var errs = [];
  addEventListener('error', function (e) { errs.push(String(e.message) + ' @' + (e.filename || '').split('/').pop() + ':' + e.lineno); });
  addEventListener('unhandledrejection', function (e) { errs.push('unhandled rejection: ' + e.reason); });
  var ce = console.error;
  console.error = function () { errs.push('console.error: ' + [].map.call(arguments, String).join(' ')); ce.apply(console, arguments); };
  var tag = (/[?&]__probe=([^&]+)/.exec(location.search) || [])[1] || 'x';
  function clipped(el) {           // is el inside something that clips or scrolls it sideways?
    for (var p = el.parentElement; p && p !== document.body; p = p.parentElement) {
      var o = getComputedStyle(p).overflowX;
      if (o !== 'visible') return true;
    }
    return false;
  }
  function measure() {
    var de = document.documentElement, wide = [];
    document.querySelectorAll('body *').forEach(function (el) {
      var b = el.getBoundingClientRect();
      if (b.width > 0 && b.right > innerWidth + 1 && getComputedStyle(el).position !== 'fixed' && !clipped(el))
        wide.push(el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).join('.') : '') + ': +' + Math.round(b.right - innerWidth) + 'px' +
          ' (in "' + ((el.parentElement && el.parentElement.textContent) || '').trim().replace(/\s+/g, ' ').slice(0, 50) + '")');
    });
    var r = { tag: tag, w: innerWidth, h: innerHeight, docOverX: de.scrollWidth - de.clientWidth, wide: wide.slice(0, 8), errors: errs };
    fetch('/__report?tag=' + tag, { method: 'POST', body: JSON.stringify(r) });
  }
  addEventListener('load', function () { setTimeout(measure, 1500); });
})();
