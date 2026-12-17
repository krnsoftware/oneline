(function () {
  function showAddedMemo() {
    var memo = document.getElementById('m-' + document.getElementById('app').getAttribute('data-added-id'));
    var input = document.getElementById('memo-input');
    if (!memo) return;

    if (memo.scrollIntoView) {
      try {
        memo.scrollIntoView({block: 'center'});
      } catch (e) {
        memo.scrollIntoView();
      }
    }

    if (input) {
      window.setTimeout(function () {
        var x = window.pageXOffset || 0;
        var y = window.pageYOffset || 0;
        try {
          input.focus({preventScroll: true});
        } catch (e) {
          input.focus();
          window.scrollTo(x, y);
        }
      }, 20);
    }
  }

  if (window.requestAnimationFrame) {
    window.requestAnimationFrame(function () {
      window.setTimeout(showAddedMemo, 20);
    });
  } else {
    window.setTimeout(showAddedMemo, 20);
  }
}());
