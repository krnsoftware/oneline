(function () {
  function showAddedMemo() {
    var id = document.getElementById('app').getAttribute('data-added-id');
    if (!id) return;
    var memo = document.getElementById('m-' + id);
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
(function () {
  var composeForm = document.getElementById('compose-form');
  var memoInput = document.getElementById('memo-input');
  var memoList = document.querySelector('.memo-list');
  var summary = document.getElementById('memo-summary');
  var sentinel = document.getElementById('scroll-sentinel');
  var loadedCount = memoList ? memoList.querySelectorAll('.memo').length : 0;
  var loadingMore = false;
  var moreRequest = null;
  var savingEdit = false;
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

  var findToggle = document.getElementById('find-toggle');
  var searchOptions = document.getElementById('search-options');
  var initialSearch = composeForm && composeForm.getAttribute('data-mode') === 'search';
  function setSearchMode(search) {
    composeForm.setAttribute('data-mode', search ? 'search' : 'post');
    composeForm.method = search ? 'get' : 'post';
    memoInput.name = search ? 'q' : 'memo';
    memoInput.placeholder = search ? 'Search (AND)' : '1行メモ';
    memoInput.setAttribute('aria-label', search ? 'Search' : '1行メモ');
    memoInput.setAttribute('autocapitalize', search ? 'none' : 'sentences');
    composeForm.querySelector('input[name="action"]').disabled = search;
    composeForm.querySelector('input[name="csrf"]').disabled = search;
    composeForm.querySelector('input[name="find"]').disabled = !search;
    searchOptions.hidden = !search;
    searchOptions.querySelectorAll('input').forEach(function (field) {
      field.disabled = !search;
    });
    composeForm.querySelector('button[type="submit"]').textContent = search ? 'Search' : 'Post';
    findToggle.textContent = search ? 'clear' : 'find';
    findToggle.href = search ? '?' : '?find=1';
    findToggle.setAttribute('aria-label', search ? '検索解除' : '検索モード');
  }
  if (findToggle && searchOptions && composeForm && memoInput) {
    findToggle.addEventListener('click', function (event) {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      if (composeForm.getAttribute('data-posting') === '1') {
        event.preventDefault();
        return;
      }
      var search = composeForm.getAttribute('data-mode') === 'search';
      if (search && initialSearch) return; // Clear existing URL filters.
      event.preventDefault();
      if (search) memoInput.value = '';
      setSearchMode(!search);
      focusMemoInput();
      if (!search) memoInput.select();
    });
    if (initialSearch) {
      focusMemoInput();
      memoInput.select();
    }
  }

  if (composeForm && memoInput && memoList && window.XMLHttpRequest) {
    composeForm.addEventListener('submit', function (event) {
      if (composeForm.getAttribute('data-mode') === 'search') return;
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
          if (xhr.responseText) {
            if (empty && empty.parentNode) empty.parentNode.removeChild(empty);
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
      var csrf = composeForm.querySelector('input[name="csrf"]').value;
      var postBody = 'action=add_ajax&csrf=' + encodeURIComponent(csrf) + '&memo=' + encodeURIComponent(body);
      if (currentQuery) {
        var fields = new URLSearchParams(currentQuery);
        ['q', 'history', 'show_deleted', 'deleted_only'].forEach(function (name) {
          if (fields.has(name)) postBody += '&' + name + '=' + encodeURIComponent(fields.get(name));
        });
      }
      xhr.send(postBody);
    }, false);
  }

  function loadMore() {
    if (!hasMore || loadingMore || savingEdit || !memoList || !sentinel) return;
    loadingMore = true;

    var url = window.location.pathname + window.location.search;
    url += (url.indexOf('?') >= 0 ? '&' : '?') + 'partial=1&offset=' + loadedCount;

    var xhr = new XMLHttpRequest();
    moreRequest = xhr;
    xhr.open('GET', url, true);
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4) return;
      loadingMore = false;
      moreRequest = null;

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

  // Keep already loaded rows and the current viewport when saving a revision.
  // Native form submission remains a fallback when JavaScript is unavailable.
  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form.classList.contains('inline-edit-form') || !window.XMLHttpRequest) return;
    event.preventDefault();
    if (savingEdit) return;
    var memo = form.closest('.memo');
    if (!memo) return;
    var values = new URLSearchParams(new FormData(form));
    values.set('action', 'edit_ajax');
    savingEdit = true;
    if (moreRequest) {
      moreRequest.abort();
      moreRequest = null;
      loadingMore = false;
    }
    var buttons = form.querySelectorAll('button');
    buttons.forEach(function (b) { b.disabled = true; });
    var xhr = new XMLHttpRequest();
    xhr.open('POST', window.location.pathname, true);
    xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded; charset=UTF-8');
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4) return;
      savingEdit = false;
      buttons.forEach(function (b) { b.disabled = false; });
      if (xhr.status === 200) {
        var next = memo.nextElementSibling || memo.previousElementSibling;
        var top = memo.getBoundingClientRect().top;
        var nextTop = next ? next.getBoundingClientRect().top : 0;
        if (xhr.responseText.trim()) {
          memo.insertAdjacentHTML('beforebegin', xhr.responseText);
          var updated = memo.previousElementSibling;
          memo.remove();
          window.scrollBy(0, updated.getBoundingClientRect().top - top);
        } else {
          memo.remove();
          loadedCount -= 1;
          updateSummary();
          if (next) window.scrollBy(0, next.getBoundingClientRect().top - nextTop);
          if (!loadedCount && !hasMore) {
            memoList.insertAdjacentHTML('beforeend', '<div class="empty">該当するメモはありません。</div>');
          }
        }
      } else if (xhr.status === 401) {
        window.location.reload();
        return;
      } else {
        alert('Save failed (' + xhr.status + ')');
      }
      if (hasMore && sentinel && sentinel.getBoundingClientRect().top < window.innerHeight + 600) loadMore();
    };
    xhr.send(values.toString());
  });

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

document.addEventListener('submit', function (event) {
  if (event.target.classList.contains('delete-form') &&
      !window.confirm('このメモを削除します。原文と履歴は保存されます。')) {
    event.preventDefault();
  }
});
document.addEventListener('change', function (event) {
  var field = event.target;
  if (field.type === 'checkbox' && (field.name === 'history' || field.name === 'show_deleted') && field.form) {
    field.form.submit();
  }
});
