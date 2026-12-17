(function () {
  function selectSearchText() {
    var input = document.getElementById('search-q');
    if (!input) return;
    input.focus();
    try {
      input.select();
      if (input.setSelectionRange) {
        input.setSelectionRange(0, input.value.length);
      }
    } catch (e) {
    }
  }

  /* Safari can move the caret after autofocus has run.
     Select again after page layout/load has settled. */
  if (window.requestAnimationFrame) {
    window.requestAnimationFrame(function () {
      window.setTimeout(selectSearchText, 30);
    });
  } else {
    window.setTimeout(selectSearchText, 30);
  }

  window.addEventListener('pageshow', function () {
    window.setTimeout(selectSearchText, 30);
  }, false);
}());
