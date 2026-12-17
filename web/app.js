(function () {
  var app = document.getElementById('app');
  var composeForm = document.getElementById('compose-form');
  var memoInput = document.getElementById('memo-input');
  var memoList = document.querySelector('.memo-list');
  var summary = document.getElementById('memo-summary');
  var sentinel = document.getElementById('scroll-sentinel');
  var searchActive = app && app.getAttribute('data-search-active') === '1';
  var loadedCount = memoList ? memoList.querySelectorAll('.memo').length : 0;
  var loadingMore = false;
  var hasMore = sentinel && sentinel.getAttribute('data-has-more') === '1';

  function updateSummary() {
    if (!summary) return;
    var suffix = summary.getAttribute('data-suffix') || '';
    summary.textContent = loadedCount + '件' + suffix;
  }

  function focusMemoInput() {
    if (!memoInput) return;
    try {
      memoInput.focus({preventScroll: true});
    } catch (e) {
      var x = window.pageXOffset || 0;
      var y = window.pageYOffset || 0;
      memoInput.focus();
      window.scrollTo(x, y);
    }
  }

  if (composeForm && memoInput && memoList && window.XMLHttpRequest) {
    composeForm.addEventListener('submit', function (event) {
      var body = memoInput.value.replace(/[\r\n\t]+/g, ' ').replace(/^\s+|\s+$/g, '');
      if (!body) {
        event.preventDefault();
        focusMemoInput();
        return;
      }
      if (composeForm.getAttribute('data-posting') === '1') {
        event.preventDefault();
        return;
      }

      event.preventDefault();
      composeForm.setAttribute('data-posting', '1');
      var button = composeForm.querySelector('button[type="submit"]');
      if (button) button.disabled = true;

      var xhr = new XMLHttpRequest();
      xhr.open('POST', composeForm.getAttribute('action') || window.location.pathname, true);
      xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded; charset=UTF-8');
      xhr.onreadystatechange = function () {
        if (xhr.readyState !== 4) return;
        composeForm.removeAttribute('data-posting');
        if (button) button.disabled = false;

        if (xhr.status === 201) {
          var empty = memoList.querySelector('.empty');
          if (empty && empty.parentNode) empty.parentNode.removeChild(empty);
          if (xhr.responseText) {
            memoList.insertAdjacentHTML('afterbegin', xhr.responseText);
            loadedCount += 1;
            updateSummary();
          }
          memoInput.value = '';
          focusMemoInput();
        } else if (xhr.status === 401) {
          window.location.reload();
        } else {
          alert('Post failed (' + xhr.status + ')');
          focusMemoInput();
        }
      };
      var currentQuery = window.location.search ? window.location.search.substring(1) : '';
      var postBody = 'action=add_ajax&memo=' + encodeURIComponent(body) + '&csrf=' + encodeURIComponent(composeForm.querySelector('input[name=csrf]').value);
      if (currentQuery) postBody += '&' + currentQuery;
      xhr.send(postBody);
    }, false);
  }

  function loadMore() {
    if (!hasMore || loadingMore || !memoList || !sentinel) return;
    loadingMore = true;

    var url = window.location.pathname + window.location.search;
    url += (url.indexOf('?') >= 0 ? '&' : '?') + 'partial=1&offset=' + loadedCount;

    var xhr = new XMLHttpRequest();
    xhr.open('GET', url, true);
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4) return;
      loadingMore = false;

      if (xhr.status === 200) {
        var count = parseInt(xhr.getResponseHeader('X-Oneline-Count') || '0', 10);
        hasMore = xhr.getResponseHeader('X-Oneline-Has-More') === '1';
        if (xhr.responseText) memoList.insertAdjacentHTML('beforeend', xhr.responseText);
        if (!isNaN(count)) loadedCount += count;
        updateSummary();
        sentinel.setAttribute('data-has-more', hasMore ? '1' : '0');
        if (!hasMore) sentinel.setAttribute('hidden', 'hidden');
      } else if (xhr.status === 401) {
        window.location.reload();
      }
    };
    xhr.send(null);
  }

  if (sentinel && hasMore) {
    if ('IntersectionObserver' in window) {
      var observer = new IntersectionObserver(function (entries) {
        if (entries && entries[0] && entries[0].isIntersecting) loadMore();
      }, {root: null, rootMargin: '600px 0px 600px 0px', threshold: 0});
      observer.observe(sentinel);
    } else {
      window.addEventListener('scroll', function () {
        var bottom = window.pageYOffset + window.innerHeight;
        var height = document.documentElement.scrollHeight || document.body.scrollHeight;
        if (height - bottom < 600) loadMore();
      }, false);
    }
  }
}());

(function () {
  function findMemo(node) {
    while (node && node !== document.body) {
      if (node.classList && node.classList.contains('memo')) return node;
      node = node.parentNode;
    }
    return null;
  }

  document.addEventListener('click', function (event) {
    var button = event.target;
    var mode = button && button.getAttribute ? button.getAttribute('data-toggle') : null;
    if (!mode) return;

    var memo = findMemo(button);
    if (!memo) return;

    var editPanel = memo.querySelector('.edit-panel');
    var historyPanel = memo.querySelector('.history-panel');
    var tools = memo.querySelector('.memo-tools');

    if (mode === 'edit') {
      if (!editPanel) return;
      var show = editPanel.hasAttribute('hidden');
      if (show) {
        editPanel.removeAttribute('hidden');
        historyPanel.setAttribute('hidden', 'hidden');
        var input = editPanel.querySelector('input[name="memo"]');
        if (input) { input.focus(); input.select(); }
      } else {
        editPanel.setAttribute('hidden', 'hidden');
      }
    } else if (mode === 'history') {
      if (!historyPanel) return;
      var showHistory = historyPanel.hasAttribute('hidden');
      if (showHistory) {
        historyPanel.removeAttribute('hidden');
        editPanel.setAttribute('hidden', 'hidden');
      } else {
        historyPanel.setAttribute('hidden', 'hidden');
      }
    }

    if (tools) tools.removeAttribute('open');
  }, false);
}());

